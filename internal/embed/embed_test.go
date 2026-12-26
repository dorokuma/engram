package embed

import (
	"context"
	"encoding/json"
	"math"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

func TestLocalHashSemanticAndCodeSimilarity(t *testing.T) {
	ctx := context.Background()
	emb := NewLocalHash(256)

	v1, err := emb.Embed(ctx, "VerifyToken constant time signature validation")
	if err != nil {
		t.Fatal(err)
	}
	v2, err := emb.Embed(ctx, "token verification signature check")
	if err != nil {
		t.Fatal(err)
	}
	vUnrelated, err := emb.Embed(ctx, "kubernetes ingress helm chart replica autoscaling")
	if err != nil {
		t.Fatal(err)
	}

	simRelated := CosineSimilarity(v1, v2)
	simUnrelated := CosineSimilarity(v1, vUnrelated)
	if simRelated <= simUnrelated+0.15 {
		t.Fatalf("expected related code text similarity (%f) >> unrelated (%f)", simRelated, simUnrelated)
	}

	// CJK similarity check.
	c1, _ := emb.Embed(ctx, "并发写入必须开启 WAL 与锁超时")
	c2, _ := emb.Embed(ctx, "WAL 锁超时 并发写入")
	if sim := CosineSimilarity(c1, c2); sim < 0.5 {
		t.Fatalf("expected strong CJK similarity, got %f", sim)
	}

	// Pack / Unpack round-trip.
	packed := PackFloat32(v1)
	unpacked, err := UnpackFloat32(packed)
	if err != nil || len(unpacked) != len(v1) {
		t.Fatalf("unpack mismatch: len=%d err=%v", len(unpacked), err)
	}
	if sim := CosineSimilarity(v1, unpacked); sim < 0.9999 {
		t.Fatalf("pack/unpack lost precision: sim=%f", sim)
	}
}

func TestNormalizeAndCosineSubnormalAndNonFinite(t *testing.T) {
	// Subnormal vector must normalize cleanly to [1, 0], never [+Inf, NaN].
	sub := []float32{1e-40, 0}
	NormalizeInPlace(sub)
	if math.IsNaN(float64(sub[0])) || math.IsInf(float64(sub[0]), 0) || math.Abs(float64(sub[0])-1.0) > 1e-6 || sub[1] != 0 {
		t.Fatalf("subnormal NormalizeInPlace corrupted vector: %v", sub)
	}

	smallest := []float32{math.SmallestNonzeroFloat32, 0}
	NormalizeInPlace(smallest)
	if math.Abs(float64(smallest[0])-1.0) > 1e-6 || smallest[1] != 0 {
		t.Fatalf("SmallestNonzeroFloat32 NormalizeInPlace failed: %v", smallest)
	}

	// Large finite vector must not overflow in float64 accumulation.
	large := []float32{math.MaxFloat32, math.MaxFloat32}
	NormalizeInPlace(large)
	if math.IsNaN(float64(large[0])) || math.IsInf(float64(large[0]), 0) || math.Abs(float64(large[0])-0.70710677) > 1e-4 {
		t.Fatalf("large finite NormalizeInPlace failed: %v", large)
	}

	// Non-finite inputs must be zeroed.
	bad := []float32{float32(math.NaN()), 1}
	NormalizeInPlace(bad)
	if bad[0] != 0 || bad[1] != 0 {
		t.Fatalf("expected NaN vector to be zeroed, got %v", bad)
	}
	badInf := []float32{float32(math.Inf(1)), 1}
	NormalizeInPlace(badInf)
	if badInf[0] != 0 || badInf[1] != 0 {
		t.Fatalf("expected Inf vector to be zeroed, got %v", badInf)
	}

	// CosineSimilarity must return 0 (never NaN/Inf) on bad inputs.
	for _, pair := range [][2][]float32{
		{{float32(math.NaN()), 1}, {1, 0}},
		{{float32(math.Inf(1)), 0}, {1, 0}},
		{{0, 0}, {1, 0}},
		{{1}, {1, 0}},
	} {
		sim := CosineSimilarity(pair[0], pair[1])
		if math.IsNaN(sim) || math.IsInf(sim, 0) || sim != 0 {
			t.Fatalf("expected CosineSimilarity(%v, %v) == 0, got %v", pair[0], pair[1], sim)
		}
	}

	// UnpackFloat32 must reject packed NaN/Inf blobs.
	if _, err := UnpackFloat32(PackFloat32([]float32{float32(math.NaN())})); err == nil {
		t.Fatal("expected UnpackFloat32 to reject NaN")
	}
	if _, err := UnpackFloat32(PackFloat32([]float32{float32(math.Inf(1))})); err == nil {
		t.Fatal("expected UnpackFloat32 to reject Inf")
	}
}

func TestHTTPEmbedderAndFallbackModelAttribution(t *testing.T) {
	ctx := context.Background()
	var failPrimary atomic.Bool
	var mode atomic.Int32 // 0=normal 4d, 1=8d mismatch, 2=zero vec, 3=oversized

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if failPrimary.Load() {
			http.Error(w, "upstream overloaded", http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch mode.Load() {
		case 1:
			_ = json.NewEncoder(w).Encode(map[string]any{
				"data": []map[string]any{{"embedding": []float32{1, 0, 0, 0, 0, 0, 0, 0}}},
			})
		case 2:
			_ = json.NewEncoder(w).Encode(map[string]any{
				"data": []map[string]any{{"embedding": []float32{0, 0, 0, 0}}},
			})
		case 3:
			_, _ = w.Write([]byte(`{"data":[{"embedding":[1,0]}],"pad":"` + strings.Repeat("A", maxEmbedResponseBytes+1024) + `"}`))
		default:
			_ = json.NewEncoder(w).Encode(map[string]any{
				"data": []map[string]any{{"embedding": []float32{3, 4, 0, 0}}},
			})
		}
	}))
	defer srv.Close()

	he := &HTTPEmbedder{Endpoint: srv.URL, Model: "demo-embed"}
	v, model, err := EmbedWithModel(ctx, he, "hello")
	if err != nil || len(v) != 4 || model != "http:demo-embed" {
		t.Fatalf("HTTPEmbedder failed: v=%v model=%q err=%v", v, model, err)
	}
	if v[0] < 0.59 || v[0] > 0.61 || v[1] < 0.79 || v[1] > 0.81 {
		t.Fatalf("expected L2-normalized [0.6, 0.8, 0, 0], got %v", v)
	}

	// Concurrent Embed + Dims under -race must be race-free.
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 5; j++ {
				if _, err := he.Embed(ctx, "concurrent"); err != nil {
					t.Errorf("concurrent Embed failed: %v", err)
				}
				if d := he.Dims(); d != 4 {
					t.Errorf("expected Dims()=4, got %d", d)
				}
			}
		}()
	}
	wg.Wait()

	// Dimension mismatch must error.
	mode.Store(1)
	if _, err := he.Embed(ctx, "mismatch"); err == nil {
		t.Fatal("expected dimension mismatch error")
	}

	// Zero vector response must error.
	mode.Store(2)
	if _, err := he.Embed(ctx, "zero"); err == nil {
		t.Fatal("expected zero vector error")
	}

	// Oversized response (> 8 MiB) must error cleanly.
	mode.Store(3)
	if _, err := he.Embed(ctx, "huge"); err == nil {
		t.Fatal("expected oversized response error")
	}

	// FallbackEmbedder model attribution: returns primary when up, fallback when down, primary when recovered!
	mode.Store(0)
	fb := &FallbackEmbedder{
		Primary:  &HTTPEmbedder{Endpoint: srv.URL, Model: "primary-model"},
		Fallback: NewLocalHash(64),
	}

	pv, pModel, err := EmbedWithModel(ctx, fb, "primary healthy")
	if err != nil || len(pv) != 4 || pModel != "http:primary-model" {
		t.Fatalf("expected primary model attribution, got len=%d model=%q err=%v", len(pv), pModel, err)
	}

	failPrimary.Store(true)
	fv, fModel, err := EmbedWithModel(ctx, fb, "primary outage")
	if err != nil || len(fv) != 64 || fModel != "local-hash-64" {
		t.Fatalf("expected fallback model attribution 'local-hash-64', got len=%d model=%q err=%v", len(fv), fModel, err)
	}

	failPrimary.Store(false)
	rv, rModel, err := EmbedWithModel(ctx, fb, "primary recovered")
	if err != nil || len(rv) != 4 || rModel != "http:primary-model" {
		t.Fatalf("expected recovered primary model attribution, got len=%d model=%q err=%v", len(rv), rModel, err)
	}

	if _, _, err := EmbedWithModel(ctx, nil, "nil"); err == nil {
		t.Fatal("expected error for nil embedder")
	}
}
