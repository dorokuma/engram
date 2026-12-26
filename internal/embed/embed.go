package embed

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"hash/fnv"
	"math"
	"net/http"
	"os"
	"strings"
	"time"
	"unicode"
)

const DefaultLocalDims = 256

// Embedder converts text into an L2-normalized dense float32 vector.
type Embedder interface {
	Name() string
	Dims() int
	Embed(ctx context.Context, text string) ([]float32, error)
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

// NormalizeInPlace L2-normalizes v in place. Zero vectors remain zero.
func NormalizeInPlace(v []float32) {
	var sum float64
	for _, x := range v {
		sum += float64(x) * float64(x)
	}
	if sum <= 0 {
		return
	}
	inv := float32(1.0 / math.Sqrt(sum))
	for i := range v {
		v[i] *= inv
	}
}

// CosineSimilarity computes cosine similarity between two equal-length L2-normalized vectors.
func CosineSimilarity(a, b []float32) float64 {
	if len(a) == 0 || len(a) != len(b) {
		return 0
	}
	var dot, na, nb float64
	for i := range a {
		fa, fb := float64(a[i]), float64(b[i])
		dot += fa * fb
		na += fa * fa
		nb += fb * fb
	}
	if na <= 0 || nb <= 0 {
		return 0
	}
	return dot / (math.Sqrt(na) * math.Sqrt(nb))
}

// PackFloat32 encodes a float32 slice into compact little-endian bytes for SQLite BLOB storage.
func PackFloat32(v []float32) []byte {
	buf := make([]byte, len(v)*4)
	for i, x := range v {
		binary.LittleEndian.PutUint32(buf[i*4:], math.Float32bits(x))
	}
	return buf
}

// UnpackFloat32 decodes a little-endian BLOB back into a float32 slice.
func UnpackFloat32(raw []byte) ([]float32, error) {
	if len(raw)%4 != 0 {
		return nil, errors.New("invalid vector blob length")
	}
	n := len(raw) / 4
	out := make([]float32, n)
	for i := 0; i < n; i++ {
		out[i] = math.Float32frombits(binary.LittleEndian.Uint32(raw[i*4:]))
	}
	return out, nil
}

// HTTPEmbedder calls an OpenAI-compatible /v1/embeddings endpoint (Ollama, vLLM, Magpie, OpenAI).
type HTTPEmbedder struct {
	Endpoint string
	APIKey   string
	Model    string
	Client   *http.Client
	dims     int
}

func (e *HTTPEmbedder) Name() string {
	return "http:" + e.Model
}

func (e *HTTPEmbedder) Dims() int {
	return e.dims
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
	var parsed struct {
		Data []struct {
			Embedding []float32 `json:"embedding"`
		} `json:"data"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&parsed); err != nil {
		return nil, err
	}
	if len(parsed.Data) == 0 || len(parsed.Data[0].Embedding) == 0 {
		return nil, errors.New("embedding response contained no vectors")
	}
	vec := parsed.Data[0].Embedding
	e.dims = len(vec)
	NormalizeInPlace(vec)
	return vec, nil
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
	return f.Fallback.Name()
}

func (f *FallbackEmbedder) Dims() int {
	if f.Primary != nil && f.Primary.Dims() > 0 {
		return f.Primary.Dims()
	}
	return f.Fallback.Dims()
}

func (f *FallbackEmbedder) Embed(ctx context.Context, text string) ([]float32, error) {
	if f.Primary != nil {
		if vec, err := f.Primary.Embed(ctx, text); err == nil && len(vec) > 0 {
			return vec, nil
		}
	}
	return f.Fallback.Embed(ctx, text)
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
