package service

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"unicode"

	"github.com/bmatcuk/doublestar/v4"

	"github.com/dorokuma/engram/internal/gitctx"
	"github.com/dorokuma/engram/internal/memory"
	"github.com/dorokuma/engram/internal/redact"
)

// checkRecordSecrets runs the secret firewall across all text and metadata fields of rec.
// When allowRedact is true, non-hard-blocked credentials are redacted in place on rec.
func checkRecordSecrets(rec *memory.Record, allowRedact bool) ([]redact.Finding, error) {
	if rec == nil {
		return nil, nil
	}
	var findings []redact.Finding

	sumRes, err := redact.Check(rec.Summary, allowRedact)
	if err != nil {
		return nil, fmt.Errorf("summary: %w", err)
	}
	findings = append(findings, sumRes.Findings...)

	detRes, err := redact.Check(rec.Detail, allowRedact)
	if err != nil {
		return nil, fmt.Errorf("detail: %w", err)
	}
	findings = append(findings, detRes.Findings...)

	branchRes, err := redact.Check(rec.BranchHint, allowRedact)
	if err != nil {
		return nil, fmt.Errorf("branch_hint: %w", err)
	}
	findings = append(findings, branchRes.Findings...)

	cleanTags, tagFindings, err := checkSliceSecrets(rec.Tags, "tags", allowRedact)
	if err != nil {
		return nil, err
	}
	findings = append(findings, tagFindings...)

	cleanSymbols, symFindings, err := checkSliceSecrets(rec.Symbols, "symbols", allowRedact)
	if err != nil {
		return nil, err
	}
	findings = append(findings, symFindings...)

	cleanPaths, pathFindings, err := checkSliceSecrets(rec.PathGlobs, "paths", allowRedact)
	if err != nil {
		return nil, err
	}
	findings = append(findings, pathFindings...)

	var cleanAnchors []memory.SymbolAnchor
	if len(rec.SymbolAnchors) > 0 {
		cleanAnchors = make([]memory.SymbolAnchor, len(rec.SymbolAnchors))
		for i, anc := range rec.SymbolAnchors {
			pRes, err := redact.Check(anc.Path, allowRedact)
			if err != nil {
				return nil, fmt.Errorf("symbol_anchors[%d].path: %w", i, err)
			}
			sRes, err := redact.Check(anc.Symbol, allowRedact)
			if err != nil {
				return nil, fmt.Errorf("symbol_anchors[%d].symbol: %w", i, err)
			}
			findings = append(findings, pRes.Findings...)
			findings = append(findings, sRes.Findings...)
			anc.Path = pRes.Text
			anc.Symbol = sRes.Text
			cleanAnchors[i] = anc
		}
	}

	if allowRedact {
		rec.Summary = sumRes.Text
		rec.Detail = detRes.Text
		rec.BranchHint = branchRes.Text
		rec.Tags = cleanTags
		rec.Symbols = cleanSymbols
		rec.PathGlobs = cleanPaths
		if len(rec.SymbolAnchors) > 0 {
			rec.SymbolAnchors = cleanAnchors
		}
	}
	return findings, nil
}

func checkSliceSecrets(items []string, field string, allowRedact bool) ([]string, []redact.Finding, error) {
	if len(items) == 0 {
		return items, nil, nil
	}
	out := make([]string, len(items))
	var findings []redact.Finding
	for i, item := range items {
		res, err := redact.Check(item, allowRedact)
		if err != nil {
			return nil, nil, fmt.Errorf("%s[%d]: %w", field, i, err)
		}
		findings = append(findings, res.Findings...)
		out[i] = res.Text
	}
	return out, findings, nil
}

// readJSONLLines streams newline-delimited lines with a hard per-line cap matching gitctx.MaxLedgerBytes.
func readJSONLLines(r io.Reader, fn func(line string) error) error {
	return readJSONLLinesWithLimit(r, gitctx.MaxLedgerBytes, fn)
}

func readJSONLLinesWithLimit(r io.Reader, maxLineBytes int64, fn func(line string) error) error {
	if maxLineBytes <= 0 {
		return fmt.Errorf("invalid JSONL line size limit: %d", maxLineBytes)
	}
	br := bufio.NewReaderSize(r, 64*1024)
	var lineBuf bytes.Buffer
	for {
		chunk, isPrefix, err := br.ReadLine()
		if len(chunk) > 0 {
			if int64(lineBuf.Len())+int64(len(chunk)) > maxLineBytes {
				return fmt.Errorf("JSONL line exceeds maximum size (%d bytes)", maxLineBytes)
			}
			lineBuf.Write(chunk)
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				if lineBuf.Len() > 0 {
					trimmed := strings.TrimSpace(lineBuf.String())
					if trimmed != "" {
						return fn(trimmed)
					}
				}
				return nil
			}
			return err
		}
		if isPrefix {
			continue
		}
		if lineBuf.Len() > 0 {
			trimmed := strings.TrimSpace(lineBuf.String())
			lineBuf.Reset()
			if trimmed != "" {
				if ferr := fn(trimmed); ferr != nil {
					return ferr
				}
			}
		}
	}
}

func inspectPermModes(dbPath string) (dirOK, fileOK, sidecarOK bool) {
	if info, err := os.Stat(filepath.Dir(dbPath)); err == nil && info.Mode().Perm() == 0o700 {
		dirOK = true
	}
	dbModeOK := false
	if info, err := os.Stat(dbPath); err == nil && info.Mode().Perm() == 0o600 {
		dbModeOK = true
	}
	sidecarOK = true
	for _, suffix := range []string{"-wal", "-shm"} {
		if info, err := os.Stat(dbPath + suffix); err == nil {
			if info.Mode().Perm() != 0o600 {
				sidecarOK = false
			}
		} else if !os.IsNotExist(err) {
			sidecarOK = false
		}
	}
	fileOK = dbModeOK && sidecarOK
	return dirOK, fileOK, sidecarOK
}

// ---------- Path Overlap, Subsumption & Safe Consolidation Guards ----------

const consolidateAutoSupersedeMinSim = 0.90

func hasGlobMeta(p string) bool {
	return strings.ContainsAny(p, "*?[{")
}

// staticGlobDir returns the longest leading slash-delimited prefix of p containing no glob metacharacters.
func staticGlobDir(p string) string {
	idx := strings.IndexAny(p, "*?[{")
	if idx < 0 {
		return p
	}
	prefix := p[:idx]
	lastSlash := strings.LastIndexByte(prefix, '/')
	if lastSlash < 0 {
		return ""
	}
	return strings.TrimSuffix(prefix[:lastSlash], "/")
}

// singlePathSubsumes reports whether every path matched by narrower is also matched by broader.
func singlePathSubsumes(broader, narrower string) bool {
	b := memory.NormalizePath(broader)
	n := memory.NormalizePath(narrower)
	if b == "" || n == "" {
		return false
	}
	if b == n || b == "**" {
		return true
	}
	if n == "**" {
		return false
	}

	// Non-glob broader acts as an exact file or segment-aligned directory prefix.
	if !hasGlobMeta(b) {
		if !hasGlobMeta(n) {
			return strings.HasPrefix(n, b+"/")
		}
		nDir := staticGlobDir(n)
		return nDir != "" && (nDir == b || strings.HasPrefix(nDir, b+"/"))
	}

	// Recursive directory glob `<dir>/**` with non-glob <dir>.
	if strings.HasSuffix(b, "/**") {
		bDir := strings.TrimSuffix(b, "/**")
		if bDir != "" && !hasGlobMeta(bDir) {
			return n == bDir || strings.HasPrefix(n, bDir+"/")
		}
	}

	// General glob broader against a concrete path narrower.
	if !hasGlobMeta(n) {
		ok, err := doublestar.Match(b, n)
		return err == nil && ok
	}

	// Both broader and narrower are globs: support common recursive extension patterns
	// such as `internal/**/*.go` subsuming `internal/store/*.go` or `internal/store/**/*.go`.
	if strings.Contains(b, "/**/") {
		parts := strings.SplitN(b, "/**/", 2)
		bPrefix, bSuffix := parts[0], parts[1]
		if !hasGlobMeta(bPrefix) && bSuffix != "" {
			nDir := staticGlobDir(n)
			underPrefix := bPrefix == "" || nDir == bPrefix || strings.HasPrefix(nDir, bPrefix+"/")
			if underPrefix && (strings.HasSuffix(n, "/"+bSuffix) || n == bSuffix) {
				return true
			}
		}
	}

	return false
}

// pathsSubsumes reports whether every pattern in olderPaths is subsumed by at least one pattern in newerPaths.
func pathsSubsumes(newerPaths, olderPaths []string) bool {
	if len(newerPaths) == 0 || len(olderPaths) == 0 {
		return false
	}
	for _, op := range olderPaths {
		covered := false
		for _, np := range newerPaths {
			if singlePathSubsumes(np, op) {
				covered = true
				break
			}
		}
		if !covered {
			return false
		}
	}
	return true
}

// singlePathOverlaps reports whether two repo-relative path or glob patterns can match a common file.
func singlePathOverlaps(pa, pb string) bool {
	a := memory.NormalizePath(pa)
	b := memory.NormalizePath(pb)
	if a == "" || b == "" {
		return false
	}
	if singlePathSubsumes(a, b) || singlePathSubsumes(b, a) {
		return true
	}

	// Symmetric doublestar match catches e.g. `internal/**/*.go` vs `internal/store/sqlite.go`
	// and `*` vs `main.go` (while refusing `internal/store_v2/db.go` vs `internal/store`).
	if hasGlobMeta(a) && !hasGlobMeta(b) {
		if ok, err := doublestar.Match(a, b); err == nil && ok {
			return true
		}
	}
	if hasGlobMeta(b) && !hasGlobMeta(a) {
		if ok, err := doublestar.Match(b, a); err == nil && ok {
			return true
		}
	}

	// When both patterns are globs, check `<dir>/**` against the other glob's static prefix.
	if hasGlobMeta(a) && hasGlobMeta(b) {
		if globOverlapsRecursiveDir(a, b) || globOverlapsRecursiveDir(b, a) {
			return true
		}
		if ok, err := doublestar.Match(a, b); err == nil && ok {
			return true
		}
		if ok, err := doublestar.Match(b, a); err == nil && ok {
			return true
		}
	}
	return false
}

func globOverlapsRecursiveDir(glob, maybeRecursive string) bool {
	if !strings.HasSuffix(maybeRecursive, "/**") {
		return false
	}
	dir := strings.TrimSuffix(maybeRecursive, "/**")
	if dir == "" || hasGlobMeta(dir) {
		return false
	}
	sdir := staticGlobDir(glob)
	if sdir == "" {
		// Root-only patterns without `/` or `**` (e.g. `*.go`) cannot match inside `dir/**`.
		return strings.Contains(glob, "**")
	}
	if sdir == dir || strings.HasPrefix(sdir, dir+"/") {
		return true
	}
	return strings.Contains(glob, "**") && strings.HasPrefix(dir, sdir+"/")
}

func pathsOverlap(a, b []string) bool {
	return len(overlappingPaths(a, b)) > 0
}

func overlappingPaths(a, b []string) []string {
	var out []string
	seen := make(map[string]struct{})
	for _, pa := range a {
		for _, pb := range b {
			if singlePathOverlaps(pa, pb) {
				key := memory.NormalizePath(pa)
				if key == "" {
					continue
				}
				if _, dup := seen[key]; !dup {
					seen[key] = struct{}{}
					out = append(out, key)
				}
			}
		}
	}
	return out
}

func sameStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	if len(a) == 0 {
		return true
	}
	sa := append([]string(nil), a...)
	sb := append([]string(nil), b...)
	sort.Strings(sa)
	sort.Strings(sb)
	for i := range sa {
		if sa[i] != sb[i] {
			return false
		}
	}
	return true
}

func symbolsCompatibleForSupersede(newerSyms, olderSyms []string) bool {
	if len(newerSyms) == 0 && len(olderSyms) == 0 {
		return true
	}
	if len(newerSyms) == 0 || len(olderSyms) == 0 {
		return false
	}
	set := make(map[string]struct{}, len(olderSyms))
	for _, s := range olderSyms {
		if t := strings.TrimSpace(s); t != "" {
			set[t] = struct{}{}
		}
	}
	for _, s := range newerSyms {
		if _, ok := set[strings.TrimSpace(s)]; ok {
			return true
		}
	}
	return false
}

var negationWords = map[string]struct{}{
	"not":        {},
	"never":      {},
	"avoid":      {},
	"forbid":     {},
	"forbidden":  {},
	"prohibit":   {},
	"prohibited": {},
	"disallow":   {},
	"disallowed": {},
	"disable":    {},
	"disabled":   {},
	"cannot":     {},
	"cant":       {},
	"dont":       {},
	"doesnt":     {},
	"mustnt":     {},
	"shouldnt":   {},
	"wont":       {},
	"without":    {},
	"no":         {},
}

var antonymPairs = [][2]string{
	{"enable", "disable"},
	{"enabled", "disabled"},
	{"allow", "deny"},
	{"allow", "forbid"},
	{"allow", "disallow"},
	{"include", "exclude"},
	{"read", "write"},
	{"before", "after"},
	{"sync", "async"},
	{"asc", "desc"},
	{"min", "max"},
	{"true", "false"},
	{"on", "off"},
	{"public", "private"},
	{"inbound", "outbound"},
	{"ingress", "egress"},
	{"client", "server"},
	{"upstream", "downstream"},
	{"encode", "decode"},
	{"encrypt", "decrypt"},
	{"import", "export"},
	{"push", "pull"},
	{"start", "stop"},
	{"open", "close"},
	{"add", "remove"},
	{"insert", "delete"},
}

func tokenizeWords(text string) []string {
	low := strings.ToLower(text)
	// Collapse contractions like mustn't / don't / can't into single tokens.
	low = strings.ReplaceAll(low, "'", "")
	low = strings.ReplaceAll(low, "\u2019", "")
	return strings.FieldsFunc(low, func(r rune) bool {
		return !unicode.IsLetter(r) && !unicode.IsDigit(r)
	})
}

func wordSet(tokens []string) map[string]struct{} {
	m := make(map[string]struct{}, len(tokens))
	for _, t := range tokens {
		m[t] = struct{}{}
	}
	return m
}

func hasNegationToken(tokens []string) bool {
	for _, t := range tokens {
		if _, ok := negationWords[t]; ok {
			return true
		}
	}
	return false
}

func numericTokens(tokens []string) map[string]struct{} {
	out := make(map[string]struct{})
	for _, t := range tokens {
		if len(t) > 0 && t[0] >= '0' && t[0] <= '9' {
			out[t] = struct{}{}
		}
	}
	return out
}

func setsEqual(a, b map[string]struct{}) bool {
	if len(a) != len(b) {
		return false
	}
	for k := range a {
		if _, ok := b[k]; !ok {
			return false
		}
	}
	return true
}

// hasPolarityOrScopeConflict returns true when two records differ in negation polarity,
// opposing antonym terms (e.g. read vs write), or numeric/duration parameters (e.g. 5s vs 30s).
func hasPolarityOrScopeConflict(a, b memory.Record) bool {
	sumTokA := tokenizeWords(a.Summary)
	sumTokB := tokenizeWords(b.Summary)
	if hasNegationToken(sumTokA) != hasNegationToken(sumTokB) {
		return true
	}

	fullTokA := tokenizeWords(a.Summary + " " + a.Detail)
	fullTokB := tokenizeWords(b.Summary + " " + b.Detail)
	if hasNegationToken(fullTokA) != hasNegationToken(fullTokB) {
		return true
	}

	setA := wordSet(fullTokA)
	setB := wordSet(fullTokB)
	for _, pair := range antonymPairs {
		_, a0 := setA[pair[0]]
		_, a1 := setA[pair[1]]
		_, b0 := setB[pair[0]]
		_, b1 := setB[pair[1]]
		if (a0 && !a1 && b1 && !b0) || (a1 && !a0 && b0 && !b1) {
			return true
		}
	}

	// Refuse auto-supersede when numeric or duration literals diverge (e.g., 5s vs 30s).
	if !setsEqual(numericTokens(fullTokA), numericTokens(fullTokB)) {
		return true
	}

	return false
}

// canAutoSupersede enforces strict safety guards before Consolidate marks older as superseded by newer.
func canAutoSupersede(newer, older memory.Record, sim float64) bool {
	if newer.Kind != older.Kind {
		return false
	}
	// Strictly require newer.CreatedAt > older.CreatedAt to prevent 1-second tie flips.
	if !newer.CreatedAt.After(older.CreatedAt) {
		return false
	}
	if sim < consolidateAutoSupersedeMinSim {
		return false
	}
	if !pathsSubsumes(newer.PathGlobs, older.PathGlobs) {
		return false
	}
	if !symbolsCompatibleForSupersede(newer.Symbols, older.Symbols) {
		return false
	}
	if hasPolarityOrScopeConflict(newer, older) {
		return false
	}
	return true
}

func formatRecallScopeLine(paths []string, inferred bool, maxTokens int) string {
	if len(paths) == 0 {
		return ""
	}
	src := "explicit"
	if inferred {
		src = "auto-detected"
	}
	prefix := fmt.Sprintf("Scope (%s): ", src)
	full := prefix + strings.Join(paths, ", ") + "\n"
	if maxTokens <= 0 {
		return full
	}
	scopeBudget := maxTokens / 4
	if scopeBudget < 24 {
		scopeBudget = 24
	}
	if memory.EstimateTokens(full) <= scopeBudget {
		return full
	}
	var shown []string
	for i, p := range paths {
		cand := append(shown, p)
		rem := len(paths) - (i + 1)
		suffix := ""
		if rem > 0 {
			suffix = fmt.Sprintf(" ... (+%d more)", rem)
		}
		line := prefix + strings.Join(cand, ", ") + suffix + "\n"
		if len(shown) > 0 && memory.EstimateTokens(line) > scopeBudget {
			break
		}
		shown = cand
	}
	rem := len(paths) - len(shown)
	if rem > 0 {
		return fmt.Sprintf("%s%s ... (+%d more)\n", prefix, strings.Join(shown, ", "), rem)
	}
	return prefix + strings.Join(shown, ", ") + "\n"
}

func formatDirtyFilesLine(files []string, maxTokens int) string {
	if len(files) == 0 {
		return ""
	}
	prefix := "Working files: "
	full := prefix + strings.Join(files, ", ") + "\n"
	if maxTokens <= 0 {
		return full
	}
	budget := maxTokens / 4
	if budget < 20 {
		budget = 20
	}
	if memory.EstimateTokens(full) <= budget {
		return full
	}
	var shown []string
	for i, f := range files {
		cand := append(shown, f)
		rem := len(files) - (i + 1)
		suffix := ""
		if rem > 0 {
			suffix = fmt.Sprintf(" ... (+%d more)", rem)
		}
		line := prefix + strings.Join(cand, ", ") + suffix + "\n"
		if len(shown) > 0 && memory.EstimateTokens(line) > budget {
			break
		}
		shown = cand
	}
	rem := len(files) - len(shown)
	if rem > 0 {
		return fmt.Sprintf("%s%s ... (+%d more)\n", prefix, strings.Join(shown, ", "), rem)
	}
	return prefix + strings.Join(shown, ", ") + "\n"
}
