package symcheck

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"go/ast"
	"go/format"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/bmatcuk/doublestar/v4"

	"github.com/dorokuma/engram/internal/memory"
)

// SymbolInfo describes a single extracted code declaration in a file.
type SymbolInfo struct {
	Path    string
	Name    string // e.g. "Open" or "Store.Search"
	Short   string // e.g. "Search"
	Kind    string // func | method | type | const | var | class | interface
	SigHash string
}

// DriftResult reports missing or signature-mutated anchored symbols.
type DriftResult struct {
	MissingSymbols    []string
	ChangedSignatures []string
}

// CaptureAnchors resolves declared symbols matching symbolNames across pathGlobs in worktreeRoot.
func CaptureAnchors(worktreeRoot string, pathGlobs, symbolNames []string) []memory.SymbolAnchor {
	if len(symbolNames) == 0 || len(pathGlobs) == 0 {
		return nil
	}
	files := expandCandidateFiles(worktreeRoot, pathGlobs)
	if len(files) == 0 {
		return nil
	}

	wanted := make(map[string]struct{}, len(symbolNames))
	for _, s := range symbolNames {
		if t := strings.TrimSpace(s); t != "" {
			wanted[t] = struct{}{}
		}
	}

	var anchors []memory.SymbolAnchor
	seen := make(map[string]struct{})
	for _, rel := range files {
		full := filepath.Join(worktreeRoot, filepath.FromSlash(rel))
		syms, err := ExtractFileSymbols(full, rel)
		if err != nil {
			continue
		}
		for _, sym := range syms {
			if !matchesWanted(sym, wanted) {
				continue
			}
			key := sym.Path + "::" + sym.Name
			if _, dup := seen[key]; dup {
				continue
			}
			seen[key] = struct{}{}
			anchors = append(anchors, memory.SymbolAnchor{
				Path:    sym.Path,
				Symbol:  sym.Name,
				Kind:    sym.Kind,
				SigHash: sym.SigHash,
			})
		}
	}
	sort.Slice(anchors, func(i, j int) bool {
		if anchors[i].Path != anchors[j].Path {
			return anchors[i].Path < anchors[j].Path
		}
		return anchors[i].Symbol < anchors[j].Symbol
	})
	return anchors
}

// VerifyAnchors checks previously captured SymbolAnchors against current disk contents.
func VerifyAnchors(worktreeRoot string, anchors []memory.SymbolAnchor) DriftResult {
	var res DriftResult
	if len(anchors) == 0 {
		return res
	}
	cache := make(map[string]map[string]SymbolInfo)
	for _, anc := range anchors {
		rel := memory.NormalizePath(anc.Path)
		if rel == "" {
			continue
		}
		symMap, ok := cache[rel]
		if !ok {
			full := filepath.Join(worktreeRoot, filepath.FromSlash(rel))
			extracted, err := ExtractFileSymbols(full, rel)
			symMap = make(map[string]SymbolInfo, len(extracted))
			if err == nil {
				for _, s := range extracted {
					symMap[s.Name] = s
					if _, exists := symMap[s.Short]; !exists {
						symMap[s.Short] = s
					}
				}
			}
			cache[rel] = symMap
		}
		cur, found := symMap[anc.Symbol]
		if !found {
			res.MissingSymbols = append(res.MissingSymbols, rel+":"+anc.Symbol)
			continue
		}
		if anc.SigHash != "" && cur.SigHash != "" && anc.SigHash != cur.SigHash {
			res.ChangedSignatures = append(res.ChangedSignatures, rel+":"+anc.Symbol)
		}
	}
	return res
}

// ExtractFileSymbols parses a source file and returns structural declarations with signature hashes.
func ExtractFileSymbols(absPath, relPath string) ([]SymbolInfo, error) {
	ext := strings.ToLower(filepath.Ext(absPath))
	switch ext {
	case ".go":
		return extractGoSymbols(absPath, relPath)
	case ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs":
		return extractRegexSymbols(absPath, relPath, tsPatterns)
	case ".py":
		return extractRegexSymbols(absPath, relPath, pyPatterns)
	case ".rs":
		return extractRegexSymbols(absPath, relPath, rustPatterns)
	case ".sh", ".bash":
		return extractRegexSymbols(absPath, relPath, shPatterns)
	default:
		return nil, nil
	}
}

func extractGoSymbols(absPath, relPath string) ([]SymbolInfo, error) {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, absPath, nil, 0)
	if err != nil {
		return nil, err
	}
	var out []SymbolInfo
	for _, decl := range file.Decls {
		switch d := decl.(type) {
		case *ast.FuncDecl:
			if d.Name == nil {
				continue
			}
			short := d.Name.Name
			name := short
			kind := "func"
			if d.Recv != nil && len(d.Recv.List) > 0 {
				recvName := receiverTypeName(d.Recv.List[0].Type)
				if recvName != "" {
					name = recvName + "." + short
					kind = "method"
				}
			}
			// Format signature WITHOUT function body so pure body edits don't cause false signature drift.
			sigDecl := &ast.FuncDecl{
				Recv: d.Recv,
				Name: d.Name,
				Type: d.Type,
			}
			out = append(out, SymbolInfo{
				Path:    relPath,
				Name:    name,
				Short:   short,
				Kind:    kind,
				SigHash: hashASTNode(fset, sigDecl),
			})
		case *ast.GenDecl:
			for _, spec := range d.Specs {
				switch s := spec.(type) {
				case *ast.TypeSpec:
					out = append(out, SymbolInfo{
						Path:    relPath,
						Name:    s.Name.Name,
						Short:   s.Name.Name,
						Kind:    "type",
						SigHash: hashASTNode(fset, s),
					})
				case *ast.ValueSpec:
					k := "var"
					if d.Tok == token.CONST {
						k = "const"
					}
					for _, ident := range s.Names {
						if ident.Name == "_" {
							continue
						}
						out = append(out, SymbolInfo{
							Path:    relPath,
							Name:    ident.Name,
							Short:   ident.Name,
							Kind:    k,
							SigHash: hashASTNode(fset, s),
						})
					}
				}
			}
		}
	}
	return out, nil
}

func receiverTypeName(expr ast.Expr) string {
	switch t := expr.(type) {
	case *ast.StarExpr:
		return receiverTypeName(t.X)
	case *ast.Ident:
		return t.Name
	case *ast.IndexExpr:
		return receiverTypeName(t.X)
	case *ast.IndexListExpr:
		return receiverTypeName(t.X)
	default:
		return ""
	}
}

func hashASTNode(fset *token.FileSet, node any) string {
	var buf bytes.Buffer
	if err := format.Node(&buf, fset, node); err != nil {
		return ""
	}
	sum := sha256.Sum256(bytes.TrimSpace(buf.Bytes()))
	return hex.EncodeToString(sum[:8])
}

type langPattern struct {
	kind string
	re   *regexp.Regexp
}

var (
	tsPatterns = []langPattern{
		{"func", regexp.MustCompile(`^\s*(?:export\s+)?(?:default\s+)?(?:async\s+)?function\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*\(([^)]*)\)`)},
		{"class", regexp.MustCompile(`^\s*(?:export\s+)?(?:default\s+)?(?:abstract\s+)?class\s+([A-Za-z_$][A-Za-z0-9_$]*)`)},
		{"interface", regexp.MustCompile(`^\s*(?:export\s+)?(?:interface|type)\s+([A-Za-z_$][A-Za-z0-9_$]*)`)},
	}
	pyPatterns = []langPattern{
		{"func", regexp.MustCompile(`^\s*(?:async\s+)?def\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(([^)]*)\)`)},
		{"class", regexp.MustCompile(`^\s*class\s+([A-Za-z_][A-Za-z0-9_]*)`)},
	}
	rustPatterns = []langPattern{
		{"func", regexp.MustCompile(`^\s*(?:pub(?:\([^)]*\))?\s+)?(?:async\s+)?fn\s+([A-Za-z_][A-Za-z0-9_]*)`)},
		{"type", regexp.MustCompile(`^\s*(?:pub(?:\([^)]*\))?\s+)?(?:struct|enum|trait)\s+([A-Za-z_][A-Za-z0-9_]*)`)},
	}
	shPatterns = []langPattern{
		{"func", regexp.MustCompile(`^\s*(?:function\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*\(\s*\)`)},
	}
)

func extractRegexSymbols(absPath, relPath string, patterns []langPattern) ([]SymbolInfo, error) {
	data, err := os.ReadFile(absPath)
	if err != nil {
		return nil, err
	}
	var out []SymbolInfo
	for _, line := range strings.Split(string(data), "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "//") || strings.HasPrefix(trimmed, "#") {
			continue
		}
		for _, p := range patterns {
			if m := p.re.FindStringSubmatch(line); len(m) >= 2 {
				sum := sha256.Sum256([]byte(strings.Join(strings.Fields(trimmed), " ")))
				out = append(out, SymbolInfo{
					Path:    relPath,
					Name:    m[1],
					Short:   m[1],
					Kind:    p.kind,
					SigHash: hex.EncodeToString(sum[:8]),
				})
				break
			}
		}
	}
	return out, nil
}

func matchesWanted(sym SymbolInfo, wanted map[string]struct{}) bool {
	if _, ok := wanted[sym.Name]; ok {
		return true
	}
	if _, ok := wanted[sym.Short]; ok {
		return true
	}
	return false
}

func expandCandidateFiles(worktreeRoot string, pathGlobs []string) []string {
	var files []string
	seen := make(map[string]struct{})
	add := func(rel string) {
		rel = memory.NormalizePath(rel)
		if rel == "" {
			return
		}
		if _, dup := seen[rel]; dup {
			return
		}
		seen[rel] = struct{}{}
		files = append(files, rel)
	}

	const maxFiles = 200
	for _, raw := range pathGlobs {
		g := memory.NormalizePath(raw)
		if g == "" {
			continue
		}
		if !strings.ContainsAny(g, "*?[") {
			full := filepath.Join(worktreeRoot, filepath.FromSlash(g))
			info, err := os.Stat(full)
			if err != nil {
				continue
			}
			if !info.IsDir() {
				add(g)
				continue
			}
			g = g + "/**"
		}
		fsys := os.DirFS(worktreeRoot)
		matches, err := doublestar.Glob(fsys, g)
		if err != nil {
			continue
		}
		for _, m := range matches {
			if len(files) >= maxFiles {
				return files
			}
			if strings.HasPrefix(m, ".git/") || strings.Contains(m, "/.git/") || strings.Contains(m, "node_modules/") {
				continue
			}
			full := filepath.Join(worktreeRoot, filepath.FromSlash(m))
			if st, err := os.Stat(full); err == nil && !st.IsDir() {
				add(m)
			}
		}
	}
	return files
}
