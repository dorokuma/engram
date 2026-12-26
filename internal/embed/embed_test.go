package embed

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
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

func TestHTTPEmbedderAndFallback(t *testing.T) {
	ctx := context.Background()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"data": []map[string]any{
				{"embedding": []float32{3, 4, 0, 0}},
			},
		})
	}))
	defer srv.Close()

	he := &HTTPEmbedder{Endpoint: srv.URL, Model: "demo-embed"}
	v, err := he.Embed(ctx, "hello")
	if err != nil || len(v) != 4 {
		t.Fatalf("HTTPEmbedder failed: v=%v err=%v", v, err)
	}
	if v[0] < 0.59 || v[0] > 0.61 || v[1] < 0.79 || v[1] > 0.81 {
		t.Fatalf("expected L2-normalized [0.6, 0.8, 0, 0], got %v", v)
	}

	// Unreachable endpoint must gracefully fall back to LocalHashEmbedder.
	fb := &FallbackEmbedder{
		Primary:  &HTTPEmbedder{Endpoint: "http://127.0.0.1:1/unreachable", Model: "bad"},
		Fallback: NewLocalHash(64),
	}
	fv, err := fb.Embed(ctx, "fallback query")
	if err != nil || len(fv) != 64 {
		t.Fatalf("FallbackEmbedder failed: len=%d err=%v", len(fv), err)
	}
}
