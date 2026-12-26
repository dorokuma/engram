package embed

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"hash/fnv"
	"io"
	"math"
	"net/http"
	"os"
	"strings"
	"sync/atomic"
	"time"
	"unicode"
)

const (
	DefaultLocalDims      = 256
	maxEmbedResponseBytes = 8 << 20
)

// Embedder converts text into an L2-normalized dense float32 vector.
type Embedder interface {
	Name() string
	Dims() int
	Embed(ctx context.Context, text string) ([]float32, error)
}

// ModelAwareEmbedder is implemented by embedders whose producing model name can vary per call
// (for example, FallbackEmbedder switching between Primary and Fallback).
type ModelAwareEmbedder interface {
	Embedder
	EmbedWithModel(ctx context.Context, text string) (vec []float32, model string, err error)
}

// EmbedWithModel embeds text with e and returns both the vector and the actual model name
// that produced it, avoiding vector model misattribution during fallback.
func EmbedWithModel(ctx context.Context, e Embedder, text string) ([]float32, string, error) {
	if e == nil {
		return nil, "", errors.New("embedder is nil")
	}
	if ma, ok := e.(ModelAwareEmbedder); ok {
		return ma.EmbedWithModel(ctx, text)
	}
	vec, err := e.Embed(ctx, text)
	if err != nil {
		return nil, "", err
	}
	return vec, e.Name(), nil
}

// LocalHashEmbedder is a zero-dependency deterministic feature-hashing embedder
// supporting camelCase/snake_case code tokens, English char 3-grams, and CJK unigrams/bigrams.
type LocalHashEmbedder struct {
	dims int
}

// NewLocalHash creates an offline deterministic embedder with the given dimensionality.
func NewLocalHash(dims int) *LocalHashEmbedder {
	if dims <= 0 {
		dims = DefaultLocalDims
	}
	return &LocalHashEmbedder{dims: dims}
}

func (e *LocalHashEmbedder) Name() string {
	return fmt.Sprintf("local-hash-%d", e.dims)
}

func (e *LocalHashEmbedder) Dims() int {
	return e.dims
}

func (e *LocalHashEmbedder) Embed(_ context.Context, text string) ([]float32, error) {
	vec := make([]float32, e.dims)
	feats := extractFeatures(text)
	if len(feats) == 0 {
		return vec, nil
	}
	for _, f := range feats {
		idx, sign := hashFeature(f.key, e.dims)
		vec[idx] += float32(sign * f.weight)
	}
	NormalizeInPlace(vec)
	return vec, nil
}

func (e *LocalHashEmbedder) EmbedWithModel(ctx context.Context, text string) ([]float32, string, error) {
	vec, err := e.Embed(ctx, text)
	if err != nil {
		return nil, "", err
	}
	return vec, e.Name(), nil
}

type weightedFeature struct {
	key    string
	weight float64
}

func extractFeatures(text string) []weightedFeature {
	if strings.TrimSpace(text) == "" {
		return nil
	}
	var out []weightedFeature

	// 1. Split camelCase / PascalCase / snake_case / path tokens for strong code-identifier matching.
	words := splitCodeTokens(text)
	for _, w := range words {
		if len(w) < 2 {
			continue
		}
		out = append(out, weightedFeature{key: "w:" + w, weight: 2.0})
		// Character 3-grams capture morphological similarity (verify <-> verification, lock <-> locked).
		if len(w) >= 3 && isASCII(w) {
			padded := "^" + w + "$"
			for i := 0; i <= len(padded)-3; i++ {
				out = append(out, weightedFeature{key: "g3:" + padded[i:i+3], weight: 0.7})
			}
		}
	}
	// Word bigrams preserve phrase semantics ("constant time", "busy timeout").
	for i := 0; i+1 < len(words); i++ {
		if len(words[i]) >= 2 && len(words[i+1]) >= 2 {
			out = append(out, weightedFeature{key: "wb:" + words[i] + "_" + words[i+1], weight: 1.4})
		}
	}

	// 2. Non-ASCII (CJK) unigrams and bigrams for multilingual recall.
	var run []rune
	flushCJK := func() {
		if len(run) == 0 {
			return
		}
		for i, r := range run {
			out = append(out, weightedFeature{key: "c1:" + string(r), weight: 1.0})
			if i+1 < len(run) {
				out = append(out, weightedFeature{key: "c2:" + string(run[i:i+2]), weight: 2.2})
			}
		}
		run = run[:0]
	}
	for _, r := range text {
		if r >= 128 && (unicode.IsLetter(r) || unicode.IsDigit(r)) {
			run = append(run, unicode.ToLower(r))
		} else {
			flushCJK()
		}
	}
	flushCJK()

	return out
}

func splitCodeTokens(s string) []string {
	var tokens []string
	var cur []rune
	flush := func() {
		if len(cur) > 0 {
			tokens = append(tokens, strings.ToLower(string(cur)))
			cur = cur[:0]
		}
	}
	runes := []rune(s)
	for i, r := range runes {
		if r >= 128 || (!unicode.IsLetter(r) && !unicode.IsDigit(r)) {
			flush()
			continue
		}
		// Split camelCase boundary (e.g. verifyToken -> verify, token; SQLStore -> sql, store).
		if len(cur) > 0 && unicode.IsUpper(r) {
			prev := cur[len(cur)-1]
			nextLower := i+1 < len(runes) && unicode.IsLower(runes[i+1])
			if unicode.IsLower(prev) || unicode.IsDigit(prev) || (unicode.IsUpper(prev) && nextLower) {
				flush()
			}
		}
		cur = append(cur, r)
	}
	flush()
	return tokens
}

func isASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= 128 {
			return false
		}
	}
	return true
}

func hashFeature(key string, dims int) (int, float64) {
	h1 := fnv.New64a()
	_, _ = h1.Write([]byte(key))
	v1 := h1.Sum64()

	h2 := fnv.New64()
	_, _ = h2.Write([]byte("s:" + key))
	v2 := h2.Sum64()

	idx := int(v1 % uint64(dims))
	sign := 1.0
	if v2&1 == 1 {
		sign = -1.0
	}
	return idx, sign
}

// NormalizeInPlace L2-normalizes v in place using float64 accumulation and scaling
// so subnormal or large finite float32 values cannot overflow to Inf/NaN.
// Zero vectors remain zero; vectors containing NaN/Inf are zeroed.
func NormalizeInPlace(v []float32) {
	var sum float64
	for _, x := range v {
		fx := float64(x)
		if math.IsNaN(fx) || math.IsInf(fx, 0) {
			for i := range v {
				v[i] = 0
			}
			return
		}
		sum += fx * fx
	}
	if sum <= 0 || math.IsNaN(sum) || math.IsInf(sum, 0) {
		return
	}
	norm := math.Sqrt(sum)
	for i, x := range v {
		v[i] = float32(float64(x) / norm)
	}
}

// CosineSimilarity computes cosine similarity between two equal-length vectors.
// Returns 0 for mismatched, empty, zero, or non-finite inputs.
func CosineSimilarity(a, b []float32) float64 {
	if len(a) == 0 || len(a) != len(b) {
		return 0
	}
	var dot, na, nb float64
	for i := range a {
		fa, fb := float64(a[i]), float64(b[i])
		if math.IsNaN(fa) || math.IsInf(fa, 0) || math.IsNaN(fb) || math.IsInf(fb, 0) {
			return 0
		}
		dot += fa * fb
		na += fa * fa
		nb += fb * fb
	}
	if na <= 0 || nb <= 0 || math.IsNaN(na) || math.IsInf(na, 0) || math.IsNaN(nb) || math.IsInf(nb, 0) {
		return 0
	}
	res := dot / (math.Sqrt(na) * math.Sqrt(nb))
	if math.IsNaN(res) || math.IsInf(res, 0) {
		return 0
	}
	if res > 1 {
		return 1
	}
	if res < -1 {
		return -1
	}
	return res
}

// PackFloat32 encodes a float32 slice into compact little-endian bytes for SQLite BLOB storage.
func PackFloat32(v []float32) []byte {
	buf := make([]byte, len(v)*4)
	for i, x := range v {
		binary.LittleEndian.PutUint32(buf[i*4:], math.Float32bits(x))
	}
	return buf
}

// UnpackFloat32 decodes a little-endian BLOB back into a finite float32 slice.
func UnpackFloat32(raw []byte) ([]float32, error) {
	if len(raw)%4 != 0 {
		return nil, errors.New("invalid vector blob length")
	}
	n := len(raw) / 4
	out := make([]float32, n)
	for i := 0; i < n; i++ {
		val := math.Float32frombits(binary.LittleEndian.Uint32(raw[i*4:]))
		if math.IsNaN(float64(val)) || math.IsInf(float64(val), 0) {
			return nil, errors.New("vector blob contains non-finite float32")
		}
		out[i] = val
	}
	return out, nil
}

// HTTPEmbedder calls an OpenAI-compatible /v1/embeddings endpoint (Ollama, vLLM, Magpie, OpenAI).
type HTTPEmbedder struct {
	Endpoint string
	APIKey   string
	Model    string
	Client   *http.Client
	dims     atomic.Int64
}

func (e *HTTPEmbedder) Name() string {
	return "http:" + e.Model
}

func (e *HTTPEmbedder) Dims() int {
	return int(e.dims.Load())
}

func (e *HTTPEmbedder) Embed(ctx context.Context, text string) ([]float32, error) {
	if strings.TrimSpace(e.Endpoint) == "" {
		return nil, errors.New("embedding endpoint is empty")
	}
	client := e.Client
	if client == nil {
		client = &http.Client{Timeout: 3 * time.Second}
	}
	body, err := json.Marshal(map[string]any{
		"model": e.Model,
		"input": text,
	})
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, e.Endpoint, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	if strings.TrimSpace(e.APIKey) != "" {
		req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(e.APIKey))
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("embedding endpoint HTTP %d", resp.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxEmbedResponseBytes+1))
	if err != nil {
		return nil, err
	}
	if len(raw) > maxEmbedResponseBytes {
		return nil, fmt.Errorf("embedding response exceeds %d byte limit", maxEmbedResponseBytes)
	}
	var parsed struct {
		Data []struct {
			Embedding []float32 `json:"embedding"`
		} `json:"data"`
	}
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return nil, err
	}
	if len(parsed.Data) == 0 || len(parsed.Data[0].Embedding) == 0 {
		return nil, errors.New("embedding response contained no vectors")
	}
	vec := parsed.Data[0].Embedding
	var sum float64
	for _, x := range vec {
		fx := float64(x)
		if math.IsNaN(fx) || math.IsInf(fx, 0) {
			return nil, errors.New("embedding vector contains non-finite value")
		}
		sum += fx * fx
	}
	if sum <= 0 || math.IsNaN(sum) || math.IsInf(sum, 0) {
		return nil, errors.New("embedding response contained zero vector")
	}
	gotDims := int64(len(vec))
	if prev := e.dims.Load(); prev == 0 {
		if !e.dims.CompareAndSwap(0, gotDims) {
			if cur := e.dims.Load(); cur != gotDims {
				return nil, fmt.Errorf("embedding dimension mismatch: got %d, expected %d", gotDims, cur)
			}
		}
	} else if prev != gotDims {
		return nil, fmt.Errorf("embedding dimension mismatch: got %d, expected %d", gotDims, prev)
	}
	NormalizeInPlace(vec)
	return vec, nil
}

func (e *HTTPEmbedder) EmbedWithModel(ctx context.Context, text string) ([]float32, string, error) {
	vec, err := e.Embed(ctx, text)
	if err != nil {
		return nil, "", err
	}
	return vec, e.Name(), nil
}

// FallbackEmbedder wraps a primary remote embedder with an offline local fallback.
type FallbackEmbedder struct {
	Primary  Embedder
	Fallback Embedder
}

func (f *FallbackEmbedder) Name() string {
	if f.Primary != nil {
		return f.Primary.Name()
	}
	if f.Fallback != nil {
		return f.Fallback.Name()
	}
	return ""
}

func (f *FallbackEmbedder) Dims() int {
	if f.Primary != nil && f.Primary.Dims() > 0 {
		return f.Primary.Dims()
	}
	if f.Fallback != nil {
		return f.Fallback.Dims()
	}
	return 0
}

func (f *FallbackEmbedder) Embed(ctx context.Context, text string) ([]float32, error) {
	vec, _, err := f.EmbedWithModel(ctx, text)
	return vec, err
}

func (f *FallbackEmbedder) EmbedWithModel(ctx context.Context, text string) ([]float32, string, error) {
	if f.Primary != nil {
		if vec, model, err := EmbedWithModel(ctx, f.Primary, text); err == nil && len(vec) > 0 {
			return vec, model, nil
		}
	}
	if f.Fallback == nil {
		return nil, "", errors.New("no fallback embedder configured")
	}
	return EmbedWithModel(ctx, f.Fallback, text)
}

// FromEnv constructs the default embedder. If ENGRAM_EMBED_URL is set, uses OpenAI-compatible HTTP
// with automatic graceful fallback to LocalHashEmbedder.
func FromEnv() Embedder {
	local := NewLocalHash(DefaultLocalDims)
	url := strings.TrimSpace(os.Getenv("ENGRAM_EMBED_URL"))
	if url == "" {
		return local
	}
	model := strings.TrimSpace(os.Getenv("ENGRAM_EMBED_MODEL"))
	if model == "" {
		model = "text-embedding-3-small"
	}
	return &FallbackEmbedder{
		Primary: &HTTPEmbedder{
			Endpoint: url,
			APIKey:   os.Getenv("ENGRAM_EMBED_API_KEY"),
			Model:    model,
		},
		Fallback: local,
	}
}
