package symcheck

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"go/ast"
	"go/format"
	"go/parser"
	"go/token"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/bmatcuk/doublestar/v4"

	"github.com/dorokuma/engram/internal/memory"
)

const (
	maxSourceFileBytes = 2 << 20 // 2 MiB
	maxCandidateFiles  = 200
	maxSigLines        = 25
)

var errGlobLimitReached = errors.New("glob file limit reached")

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

type fileSymbols struct {
	byName  map[string][]SymbolInfo
	byShort map[string][]SymbolInfo
}

// CaptureAnchors resolves declared symbols matching symbolNames across pathGlobs in worktreeRoot.
func CaptureAnchors(worktreeRoot string, pathGlobs, symbolNames []string) []memory.SymbolAnchor {
	if len(symbolNames) == 0 || len(pathGlobs) == 0 {
		return nil
	}
	rootReal, err := resolveRootDir(worktreeRoot)
	if err != nil {
		return nil
	}
	files := expandCandidateFiles(rootReal, pathGlobs)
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
		full, cleanRel, ok := resolveContainedFile(rootReal, rel)
		if !ok {
			continue
		}
		syms, err := ExtractFileSymbols(full, cleanRel)
		if err != nil {
			continue
		}
		for _, sym := range syms {
			if !matchesWanted(sym, wanted) {
				continue
			}
			key := sym.Path + "::" + sym.Kind + "::" + sym.Name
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
		if anchors[i].Symbol != anchors[j].Symbol {
			return anchors[i].Symbol < anchors[j].Symbol
		}
		return anchors[i].Kind < anchors[j].Kind
	})
	return anchors
}

// VerifyAnchors checks previously captured SymbolAnchors against current disk contents,
// enforcing worktree containment, regular-file checks, size caps, and kind-safe multi-symbol matching.
func VerifyAnchors(worktreeRoot string, anchors []memory.SymbolAnchor) DriftResult {
	var res DriftResult
	if len(anchors) == 0 {
		return res
	}
	rootReal, rootErr := resolveRootDir(worktreeRoot)
	cache := make(map[string]*fileSymbols)
	for _, anc := range anchors {
		rawPath := strings.TrimSpace(anc.Path)
		if rawPath == "" {
			continue
		}
		dispRel := memory.NormalizePath(rawPath)
		if dispRel == "" {
			dispRel = rawPath
		}
		if rootErr != nil {
			res.MissingSymbols = append(res.MissingSymbols, dispRel+":"+anc.Symbol)
			continue
		}
		full, rel, ok := resolveContainedFile(rootReal, rawPath)
		if !ok {
			res.MissingSymbols = append(res.MissingSymbols, dispRel+":"+anc.Symbol)
			continue
		}
		fsym, cached := cache[rel]
		if !cached {
			extracted, err := ExtractFileSymbols(full, rel)
			fsym = &fileSymbols{
				byName:  make(map[string][]SymbolInfo, len(extracted)),
				byShort: make(map[string][]SymbolInfo, len(extracted)),
			}
			if err == nil {
				for _, s := range extracted {
					fsym.byName[s.Name] = append(fsym.byName[s.Name], s)
					fsym.byShort[s.Short] = append(fsym.byShort[s.Short], s)
				}
			}
			cache[rel] = fsym
		}
		candidates := matchAnchorCandidates(fsym, anc)
		if len(candidates) == 0 {
			res.MissingSymbols = append(res.MissingSymbols, rel+":"+anc.Symbol)
			continue
		}
		if anc.SigHash == "" {
			continue
		}
		sigMatched := false
		for _, c := range candidates {
			if c.SigHash == "" || c.SigHash == anc.SigHash {
				sigMatched = true
				break
			}
		}
		if !sigMatched {
			res.ChangedSignatures = append(res.ChangedSignatures, rel+":"+anc.Symbol)
		}
	}
	return res
}

func matchAnchorCandidates(fsym *fileSymbols, anc memory.SymbolAnchor) []SymbolInfo {
	if fsym == nil {
		return nil
	}
	wantKind := strings.TrimSpace(anc.Kind)
	if exact := fsym.byName[anc.Symbol]; len(exact) > 0 {
		if wantKind == "" {
			return exact
		}
		var filtered []SymbolInfo
		for _, c := range exact {
			if c.Kind == wantKind {
				filtered = append(filtered, c)
			}
		}
		if len(filtered) > 0 {
			return filtered
		}
	}
	// Short-name fallback only when exact Name+Kind did not match; never match a method for Kind=="func".
	if shorts := fsym.byShort[anc.Symbol]; len(shorts) > 0 {
		var filtered []SymbolInfo
		for _, c := range shorts {
			if wantKind != "" {
				if c.Kind != wantKind {
					continue
				}
			}
			filtered = append(filtered, c)
		}
		return filtered
	}
	return nil
}

// ExtractFileSymbols parses a source file and returns structural declarations with signature hashes.
func ExtractFileSymbols(absPath, relPath string) ([]SymbolInfo, error) {
	ext := strings.ToLower(filepath.Ext(absPath))
	switch ext {
	case ".go":
		return extractGoSymbols(absPath, relPath)
	case ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs":
		return extractTSSymbols(absPath, relPath)
	case ".py":
		return extractPySymbols(absPath, relPath)
	case ".rs":
		return extractRustSymbols(absPath, relPath)
	case ".sh", ".bash":
		return extractShSymbols(absPath, relPath)
	default:
		return nil, nil
	}
}

func readBoundedRegularFile(absPath string, maxBytes int64) ([]byte, error) {
	f, err := os.Open(absPath)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() {
		return nil, errors.New("symbol check requires a regular file")
	}
	if st.Size() > maxBytes {
		return nil, fmt.Errorf("file exceeds %d byte symbol check limit", maxBytes)
	}
	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("file exceeds %d byte symbol check limit", maxBytes)
	}
	return data, nil
}

func extractGoSymbols(absPath, relPath string) ([]SymbolInfo, error) {
	data, err := readBoundedRegularFile(absPath, maxSourceFileBytes)
	if err != nil {
		return nil, err
	}
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, absPath, data, 0)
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
			// Format signature WITHOUT function body using a fresh FileSet so
			// body edits and multiline reflows do not cause false signature drift.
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
				SigHash: hashASTNode(sigDecl, ""),
			})
		case *ast.GenDecl:
			var lastConstType ast.Expr
			var lastConstValues []ast.Expr
			for specIdx, spec := range d.Specs {
				switch s := spec.(type) {
				case *ast.TypeSpec:
					out = append(out, SymbolInfo{
						Path:    relPath,
						Name:    s.Name.Name,
						Short:   s.Name.Name,
						Kind:    "type",
						SigHash: hashASTNode(s, ""),
					})
				case *ast.ValueSpec:
					k := "var"
					effType := s.Type
					effValues := s.Values
					if d.Tok == token.CONST {
						k = "const"
						if len(effValues) == 0 && len(lastConstValues) > 0 {
							effType = lastConstType
							effValues = lastConstValues
						} else if len(s.Values) > 0 {
							lastConstType = s.Type
							lastConstValues = s.Values
						}
					}
					usesIota := d.Tok == token.CONST && exprListUsesIota(effValues)
					for nameIdx, ident := range s.Names {
						if ident.Name == "_" {
							continue
						}
						singleSpec := &ast.ValueSpec{
							Names: []*ast.Ident{ident},
							Type:  effType,
						}
						var suffix strings.Builder
						if nameIdx < len(effValues) {
							singleSpec.Values = []ast.Expr{effValues[nameIdx]}
						} else if len(effValues) == 1 && len(s.Names) > 1 {
							singleSpec.Values = effValues
							fmt.Fprintf(&suffix, " @pos=%d", nameIdx)
						}
						if usesIota {
							fmt.Fprintf(&suffix, " @iota=%d", specIdx)
						}
						out = append(out, SymbolInfo{
							Path:    relPath,
							Name:    ident.Name,
							Short:   ident.Name,
							Kind:    k,
							SigHash: hashASTNode(singleSpec, suffix.String()),
						})
					}
				}
			}
		}
	}
	return out, nil
}

func exprListUsesIota(exprs []ast.Expr) bool {
	found := false
	for _, e := range exprs {
		ast.Inspect(e, func(n ast.Node) bool {
			if found {
				return false
			}
			if id, ok := n.(*ast.Ident); ok && id.Name == "iota" {
				found = true
				return false
			}
			return true
		})
		if found {
			return true
		}
	}
	return false
}

func receiverTypeName(expr ast.Expr) string {
	switch t := expr.(type) {
	case *ast.ParenExpr:
		return receiverTypeName(t.X)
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

func hashASTNode(node any, extraContext string) string {
	var buf bytes.Buffer
	// Fresh FileSet strips source line positions so single-line vs multiline
	// formatting reflows produce identical canonical signature hashes.
	if err := format.Node(&buf, token.NewFileSet(), node); err != nil {
		return ""
	}
	trimmed := bytes.TrimSpace(buf.Bytes())
	if extraContext != "" {
		trimmed = append(trimmed, []byte(extraContext)...)
	}
	sum := sha256.Sum256(trimmed)
	return hex.EncodeToString(sum[:8])
}

var (
	tsFuncRe      = regexp.MustCompile(`^\s*(?:export\s+)?(?:default\s+)?(?:declare\s+)?(?:async\s+)?function\s*\*?\s*([A-Za-z_$][A-Za-z0-9_$]*)\s*(?:<|\()`)
	tsClassRe     = regexp.MustCompile(`^\s*(?:export\s+)?(?:default\s+)?(?:declare\s+)?(?:abstract\s+)?class\s+([A-Za-z_$][A-Za-z0-9_$]*)\b`)
	tsInterfaceRe = regexp.MustCompile(`^\s*(?:export\s+)?(?:declare\s+)?interface\s+([A-Za-z_$][A-Za-z0-9_$]*)\b`)
	tsTypeRe      = regexp.MustCompile(`^\s*(?:export\s+)?(?:declare\s+)?type\s+([A-Za-z_$][A-Za-z0-9_$]*)\b`)

	pyFuncRe  = regexp.MustCompile(`^\s*(?:async\s+)?def\s+([A-Za-z_][A-Za-z0-9_]*)\s*(?:\[|\()`)
	pyClassRe = regexp.MustCompile(`^\s*class\s+([A-Za-z_][A-Za-z0-9_]*)\b`)

	rustFuncRe = regexp.MustCompile(`^\s*(?:pub(?:\([^)]*\))?\s+)?(?:(?:default|const|async|unsafe)\s+)*(?:extern\s+(?:"[^"]*"\s+)?)?fn\s+([A-Za-z_][A-Za-z0-9_]*)\s*(?:<|\()`)
	rustTypeRe = regexp.MustCompile(`^\s*(?:pub(?:\([^)]*\))?\s+)?(?:struct|enum|trait)\s+([A-Za-z_][A-Za-z0-9_]*)\b`)

	shParenFuncRe   = regexp.MustCompile(`^\s*(?:function\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*\(\s*\)`)
	shKeywordFuncRe = regexp.MustCompile(`^\s*function\s+([A-Za-z_][A-Za-z0-9_]*)(?:\s*\(\s*\))?\s*(?:\{|$)`)
)

var shReservedKeywords = map[string]struct{}{
	"if": {}, "then": {}, "elif": {}, "else": {}, "fi": {},
	"for": {}, "while": {}, "until": {}, "do": {}, "done": {},
	"case": {}, "esac": {}, "select": {}, "in": {}, "function": {},
}

func extractTSSymbols(absPath, relPath string) ([]SymbolInfo, error) {
	data, err := readBoundedRegularFile(absPath, maxSourceFileBytes)
	if err != nil {
		return nil, err
	}
	cleaned := stripCStyleComments(string(data), false)
	lines := strings.Split(cleaned, "\n")
	var out []SymbolInfo
	for i := 0; i < len(lines); i++ {
		line := lines[i]
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		switch {
		case tsFuncRe.MatchString(line):
			m := tsFuncRe.FindStringSubmatch(line)
			sig, endLine := accumulateCStyleSig(lines, i, true, false)
			out = append(out, makeSymbolInfo(relPath, m[1], "func", sig))
			i = endLine
		case tsClassRe.MatchString(line):
			m := tsClassRe.FindStringSubmatch(line)
			sig, endLine := accumulateUntilBraceOrSemi(lines, i, 10)
			out = append(out, makeSymbolInfo(relPath, m[1], "class", sig))
			i = endLine
		case tsInterfaceRe.MatchString(line):
			m := tsInterfaceRe.FindStringSubmatch(line)
			sig, endLine := accumulateUntilBraceOrSemi(lines, i, 10)
			out = append(out, makeSymbolInfo(relPath, m[1], "interface", sig))
			i = endLine
		case tsTypeRe.MatchString(line):
			m := tsTypeRe.FindStringSubmatch(line)
			sig := strings.TrimSuffix(trimmed, ";")
			out = append(out, makeSymbolInfo(relPath, m[1], "interface", sig))
		}
	}
	return out, nil
}

func extractPySymbols(absPath, relPath string) ([]SymbolInfo, error) {
	data, err := readBoundedRegularFile(absPath, maxSourceFileBytes)
	if err != nil {
		return nil, err
	}
	cleaned := stripPythonCommentsAndDocstrings(string(data))
	lines := strings.Split(cleaned, "\n")
	var out []SymbolInfo
	for i := 0; i < len(lines); i++ {
		line := lines[i]
		if strings.TrimSpace(line) == "" {
			continue
		}
		switch {
		case pyFuncRe.MatchString(line):
			m := pyFuncRe.FindStringSubmatch(line)
			sig, endLine := accumulatePythonHeader(lines, i, true)
			out = append(out, makeSymbolInfo(relPath, m[1], "func", sig))
			i = endLine
		case pyClassRe.MatchString(line):
			m := pyClassRe.FindStringSubmatch(line)
			sig, endLine := accumulatePythonHeader(lines, i, false)
			out = append(out, makeSymbolInfo(relPath, m[1], "class", sig))
			i = endLine
		}
	}
	return out, nil
}

func extractRustSymbols(absPath, relPath string) ([]SymbolInfo, error) {
	data, err := readBoundedRegularFile(absPath, maxSourceFileBytes)
	if err != nil {
		return nil, err
	}
	cleaned := stripCStyleComments(string(data), true)
	lines := strings.Split(cleaned, "\n")
	var out []SymbolInfo
	for i := 0; i < len(lines); i++ {
		line := lines[i]
		if strings.TrimSpace(line) == "" {
			continue
		}
		switch {
		case rustFuncRe.MatchString(line):
			m := rustFuncRe.FindStringSubmatch(line)
			sig, endLine := accumulateCStyleSig(lines, i, true, true)
			out = append(out, makeSymbolInfo(relPath, m[1], "func", sig))
			i = endLine
		case rustTypeRe.MatchString(line):
			m := rustTypeRe.FindStringSubmatch(line)
			sig, endLine := accumulateUntilBraceOrSemi(lines, i, 15)
			out = append(out, makeSymbolInfo(relPath, m[1], "type", sig))
			i = endLine
		}
	}
	return out, nil
}

func extractShSymbols(absPath, relPath string) ([]SymbolInfo, error) {
	data, err := readBoundedRegularFile(absPath, maxSourceFileBytes)
	if err != nil {
		return nil, err
	}
	cleaned := stripShellComments(string(data))
	lines := strings.Split(cleaned, "\n")
	var out []SymbolInfo
	for _, line := range lines {
		if strings.TrimSpace(line) == "" {
			continue
		}
		var name string
		if m := shParenFuncRe.FindStringSubmatch(line); len(m) >= 2 {
			name = m[1]
		} else if m := shKeywordFuncRe.FindStringSubmatch(line); len(m) >= 2 {
			name = m[1]
		}
		if name == "" {
			continue
		}
		if _, reserved := shReservedKeywords[name]; reserved {
			continue
		}
		// Strip inline body after '{' so body edits never cause false signature drift.
		sig := line
		if idx := strings.IndexByte(sig, '{'); idx >= 0 {
			sig = sig[:idx]
		}
		out = append(out, makeSymbolInfo(relPath, name, "func", sig))
	}
	return out, nil
}

func makeSymbolInfo(relPath, name, kind, rawSig string) SymbolInfo {
	canon := canonicalizeSig(rawSig)
	sum := sha256.Sum256([]byte(canon))
	return SymbolInfo{
		Path:    relPath,
		Name:    name,
		Short:   name,
		Kind:    kind,
		SigHash: hex.EncodeToString(sum[:8]),
	}
}

func canonicalizeSig(sig string) string {
	s := strings.Join(strings.Fields(sig), " ")
	// Normalize spacing around delimiters so multiline formatting reflows hash identically.
	replacements := [][2]string{
		{"( ", "("},
		{" )", ")"},
		{"[ ", "["},
		{" ]", "]"},
		{"< ", "<"},
		{" >", ">"},
		{" ,", ","},
		{",)", ")"},
		{",]", "]"},
		{",>", ">"},
	}
	for {
		prev := s
		for _, pair := range replacements {
			s = strings.ReplaceAll(s, pair[0], pair[1])
		}
		if s == prev {
			break
		}
	}
	return strings.TrimSpace(s)
}

func accumulateCStyleSig(lines []string, start int, requireParen, isRust bool) (string, int) {
	var b strings.Builder
	parenDepth := 0
	bracketDepth := 0
	angleDepth := 0
	seenParen := !requireParen
	limit := start + maxSigLines
	if limit > len(lines) {
		limit = len(lines)
	}
	endLine := start
	for idx := start; idx < limit; idx++ {
		endLine = idx
		line := lines[idx]
		if idx > start {
			b.WriteByte(' ')
		}
		inDouble := false
		inSingle := false
		for j := 0; j < len(line); j++ {
			ch := line[j]
			if inDouble {
				b.WriteByte(ch)
				if ch == '\\' && j+1 < len(line) {
					j++
					b.WriteByte(line[j])
				} else if ch == '"' {
					inDouble = false
				}
				continue
			}
			if inSingle {
				b.WriteByte(ch)
				if ch == '\\' && j+1 < len(line) {
					j++
					b.WriteByte(line[j])
				} else if ch == '\'' {
					inSingle = false
				}
				continue
			}
			switch ch {
			case '"':
				inDouble = true
				b.WriteByte(ch)
			case '\'':
				// Only enter single-quoted literal if it looks like a quoted string/char on this line,
				// avoiding Rust lifetimes such as 'a or 'static.
				if !isRust || isRustCharLiteralAt(line, j) {
					inSingle = true
				}
				b.WriteByte(ch)
			case '(':
				parenDepth++
				seenParen = true
				b.WriteByte(ch)
			case ')':
				if parenDepth > 0 {
					parenDepth--
				}
				b.WriteByte(ch)
			case '[':
				bracketDepth++
				b.WriteByte(ch)
			case ']':
				if bracketDepth > 0 {
					bracketDepth--
				}
				b.WriteByte(ch)
			case '<':
				angleDepth++
				b.WriteByte(ch)
			case '>':
				// Ignore arrow operators -> and =>
				if (j == 0 || (line[j-1] != '-' && line[j-1] != '=')) && angleDepth > 0 {
					angleDepth--
				}
				b.WriteByte(ch)
			case '{', ';':
				if seenParen && parenDepth == 0 && bracketDepth == 0 && angleDepth == 0 {
					return b.String(), idx
				}
				b.WriteByte(ch)
			default:
				b.WriteByte(ch)
			}
		}
		if seenParen && parenDepth == 0 && bracketDepth == 0 && angleDepth == 0 {
			trimmed := strings.TrimSpace(line)
			if trimmed == "" {
				continue
			}
			// If next non-empty line starts a body '{', we already have the complete signature.
			nextNonEmpty := peekNextNonEmpty(lines, idx+1)
			if strings.HasPrefix(nextNonEmpty, "{") {
				return b.String(), idx
			}
			// Continue onto next line if signature ends with a continuation token or Rust `where`.
			if strings.HasSuffix(trimmed, ",") ||
				strings.HasSuffix(trimmed, "->") ||
				strings.HasSuffix(trimmed, "=>") ||
				strings.HasSuffix(trimmed, ":") ||
				strings.HasSuffix(trimmed, "|") ||
				strings.HasSuffix(trimmed, "&") ||
				strings.HasSuffix(trimmed, "+") ||
				strings.HasSuffix(trimmed, "where") ||
				strings.HasPrefix(nextNonEmpty, "where ") ||
				nextNonEmpty == "where" {
				continue
			}
			return b.String(), idx
		}
	}
	return b.String(), endLine
}

func accumulateUntilBraceOrSemi(lines []string, start, maxLines int) (string, int) {
	var b strings.Builder
	parenDepth := 0
	bracketDepth := 0
	angleDepth := 0
	limit := start + maxLines
	if limit > len(lines) {
		limit = len(lines)
	}
	endLine := start
	for idx := start; idx < limit; idx++ {
		endLine = idx
		line := lines[idx]
		if idx > start {
			b.WriteByte(' ')
		}
		for j := 0; j < len(line); j++ {
			ch := line[j]
			switch ch {
			case '(':
				parenDepth++
				b.WriteByte(ch)
			case ')':
				if parenDepth > 0 {
					parenDepth--
				}
				b.WriteByte(ch)
			case '[':
				bracketDepth++
				b.WriteByte(ch)
			case ']':
				if bracketDepth > 0 {
					bracketDepth--
				}
				b.WriteByte(ch)
			case '<':
				angleDepth++
				b.WriteByte(ch)
			case '>':
				if (j == 0 || (line[j-1] != '-' && line[j-1] != '=')) && angleDepth > 0 {
					angleDepth--
				}
				b.WriteByte(ch)
			case '{', ';':
				if parenDepth == 0 && bracketDepth == 0 && angleDepth == 0 {
					return b.String(), idx
				}
				b.WriteByte(ch)
			default:
				b.WriteByte(ch)
			}
		}
		if parenDepth == 0 && bracketDepth == 0 && angleDepth == 0 {
			nextNonEmpty := peekNextNonEmpty(lines, idx+1)
			if strings.HasPrefix(nextNonEmpty, "{") {
				return b.String(), idx
			}
			trimmed := strings.TrimSpace(line)
			if !strings.HasSuffix(trimmed, ",") && !strings.HasSuffix(trimmed, "where") && !strings.HasPrefix(nextNonEmpty, "where ") && nextNonEmpty != "where" {
				return b.String(), idx
			}
		}
	}
	return b.String(), endLine
}

func accumulatePythonHeader(lines []string, start int, requireParen bool) (string, int) {
	var b strings.Builder
	parenDepth := 0
	bracketDepth := 0
	braceDepth := 0
	seenParen := !requireParen
	limit := start + maxSigLines
	if limit > len(lines) {
		limit = len(lines)
	}
	endLine := start
	for idx := start; idx < limit; idx++ {
		endLine = idx
		line := lines[idx]
		if idx > start {
			b.WriteByte(' ')
		}
		var quote byte
		for j := 0; j < len(line); j++ {
			ch := line[j]
			if quote != 0 {
				b.WriteByte(ch)
				if ch == '\\' && j+1 < len(line) {
					j++
					b.WriteByte(line[j])
				} else if ch == quote {
					quote = 0
				}
				continue
			}
			switch ch {
			case '"', '\'':
				quote = ch
				b.WriteByte(ch)
			case '(':
				parenDepth++
				seenParen = true
				b.WriteByte(ch)
			case ')':
				if parenDepth > 0 {
					parenDepth--
				}
				b.WriteByte(ch)
			case '[':
				bracketDepth++
				b.WriteByte(ch)
			case ']':
				if bracketDepth > 0 {
					bracketDepth--
				}
				b.WriteByte(ch)
			case '{':
				braceDepth++
				b.WriteByte(ch)
			case '}':
				if braceDepth > 0 {
					braceDepth--
				}
				b.WriteByte(ch)
			case ':':
				b.WriteByte(ch)
				if seenParen && parenDepth == 0 && bracketDepth == 0 && braceDepth == 0 {
					return b.String(), idx
				}
			default:
				b.WriteByte(ch)
			}
		}
	}
	return b.String(), endLine
}

func peekNextNonEmpty(lines []string, from int) string {
	for i := from; i < len(lines); i++ {
		if t := strings.TrimSpace(lines[i]); t != "" {
			return t
		}
	}
	return ""
}

// stripCStyleComments removes // line comments and /* ... */ block comments while
// preserving newlines and respecting string literals (plus Rust nested comments/lifetimes).
func stripCStyleComments(src string, isRust bool) string {
	var b strings.Builder
	b.Grow(len(src))
	n := len(src)
	inLine := false
	blockDepth := 0
	var strQuote byte

	for i := 0; i < n; i++ {
		ch := src[i]
		if inLine {
			if ch == '\n' {
				inLine = false
				b.WriteByte('\n')
			}
			continue
		}
		if blockDepth > 0 {
			if isRust && ch == '/' && i+1 < n && src[i+1] == '*' {
				blockDepth++
				i++
				continue
			}
			if ch == '*' && i+1 < n && src[i+1] == '/' {
				blockDepth--
				i++
				b.WriteByte(' ')
				continue
			}
			if ch == '\n' {
				b.WriteByte('\n')
			}
			continue
		}
		if strQuote != 0 {
			b.WriteByte(ch)
			if ch == '\\' && i+1 < n {
				i++
				b.WriteByte(src[i])
			} else if ch == strQuote {
				strQuote = 0
			}
			continue
		}

		// Rust raw strings: r"...", r#"..."#, etc.
		if isRust && ch == 'r' && (i == 0 || !isIdentChar(src[i-1])) {
			hashes := 0
			k := i + 1
			for k < n && src[k] == '#' {
				hashes++
				k++
			}
			if k < n && src[k] == '"' {
				b.WriteString(src[i : k+1])
				k++
				for k < n {
					b.WriteByte(src[k])
					if src[k] == '"' {
						matched := true
						for h := 0; h < hashes; h++ {
							if k+1+h >= n || src[k+1+h] != '#' {
								matched = false
								break
							}
						}
						if matched {
							for h := 0; h < hashes; h++ {
								k++
								b.WriteByte(src[k])
							}
							break
						}
					}
					k++
				}
				i = k
				continue
			}
		}

		if ch == '/' && i+1 < n {
			if src[i+1] == '/' {
				inLine = true
				i++
				continue
			}
			if src[i+1] == '*' {
				blockDepth = 1
				i++
				b.WriteByte(' ')
				continue
			}
		}
		if ch == '"' || (!isRust && (ch == '\'' || ch == '`')) {
			strQuote = ch
			b.WriteByte(ch)
			continue
		}
		if isRust && ch == '\'' && isRustCharLiteralAt(src, i) {
			strQuote = '\''
			b.WriteByte(ch)
			continue
		}
		b.WriteByte(ch)
	}
	return b.String()
}

func isRustCharLiteralAt(src string, i int) bool {
	if i+2 >= len(src) {
		return false
	}
	if src[i+1] == '\\' {
		for k := i + 2; k < len(src) && k < i+12; k++ {
			if src[k] == '\n' {
				return false
			}
			if src[k] == '\'' {
				return true
			}
		}
		return false
	}
	return src[i+2] == '\''
}

func isIdentChar(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_'
}

// stripPythonCommentsAndDocstrings removes # comments and top-level/class/function
// triple-quoted docstrings while preserving newlines.
func stripPythonCommentsAndDocstrings(src string) string {
	var b strings.Builder
	b.Grow(len(src))
	n := len(src)
	parenDepth := 0

	for i := 0; i < n; i++ {
		ch := src[i]
		if ch == '#' {
			for i < n && src[i] != '\n' {
				i++
			}
			if i < n && src[i] == '\n' {
				b.WriteByte('\n')
			}
			continue
		}
		if (ch == '"' || ch == '\'') && i+2 < n && src[i+1] == ch && src[i+2] == ch {
			q := ch
			stripContent := parenDepth == 0
			if !stripContent {
				b.WriteString(src[i : i+3])
			} else {
				b.WriteByte(' ')
			}
			i += 3
			for i < n {
				if src[i] == '\\' && i+1 < n {
					if !stripContent {
						b.WriteByte(src[i])
						b.WriteByte(src[i+1])
					} else if src[i+1] == '\n' {
						b.WriteByte('\n')
					}
					i += 2
					continue
				}
				if i+2 < n && src[i] == q && src[i+1] == q && src[i+2] == q {
					if !stripContent {
						b.WriteString(src[i : i+3])
					}
					i += 2
					break
				}
				if !stripContent {
					b.WriteByte(src[i])
				} else if src[i] == '\n' {
					b.WriteByte('\n')
				}
				i++
			}
			continue
		}
		if ch == '"' || ch == '\'' {
			q := ch
			b.WriteByte(ch)
			i++
			for i < n {
				b.WriteByte(src[i])
				if src[i] == '\\' && i+1 < n {
					i++
					b.WriteByte(src[i])
				} else if src[i] == q || src[i] == '\n' {
					break
				}
				i++
			}
			continue
		}
		switch ch {
		case '(', '[', '{':
			parenDepth++
		case ')', ']', '}':
			if parenDepth > 0 {
				parenDepth--
			}
		}
		b.WriteByte(ch)
	}
	return b.String()
}

func stripShellComments(src string) string {
	var b strings.Builder
	b.Grow(len(src))
	n := len(src)
	inSingle := false
	inDouble := false
	for i := 0; i < n; i++ {
		ch := src[i]
		if inSingle {
			b.WriteByte(ch)
			if ch == '\'' {
				inSingle = false
			}
			continue
		}
		if inDouble {
			b.WriteByte(ch)
			if ch == '\\' && i+1 < n {
				i++
				b.WriteByte(src[i])
			} else if ch == '"' {
				inDouble = false
			}
			continue
		}
		if ch == '\\' && i+1 < n {
			b.WriteByte(ch)
			i++
			b.WriteByte(src[i])
			continue
		}
		if ch == '\'' {
			inSingle = true
			b.WriteByte(ch)
			continue
		}
		if ch == '"' {
			inDouble = true
			b.WriteByte(ch)
			continue
		}
		if ch == '#' && (i == 0 || isShellCommentDelimiter(src[i-1])) {
			for i < n && src[i] != '\n' {
				i++
			}
			if i < n && src[i] == '\n' {
				b.WriteByte('\n')
			}
			continue
		}
		b.WriteByte(ch)
	}
	return b.String()
}

func isShellCommentDelimiter(prev byte) bool {
	switch prev {
	case ' ', '\t', '\n', '\r', ';', '|', '&', '(', ')', '{', '}':
		return true
	default:
		return false
	}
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

func isSupportedSourceExt(p string) bool {
	switch strings.ToLower(filepath.Ext(p)) {
	case ".go", ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".py", ".rs", ".sh", ".bash":
		return true
	default:
		return false
	}
}

var ignoredDirNames = map[string]struct{}{
	".git":         {},
	"node_modules": {},
	"vendor":       {},
	"dist":         {},
	"target":       {},
	".venv":        {},
}

func isIgnoredPath(rel string) bool {
	for _, seg := range strings.Split(rel, "/") {
		if _, skip := ignoredDirNames[seg]; skip {
			return true
		}
	}
	return false
}

func hasRawUnsafePath(raw string) bool {
	s := strings.TrimSpace(raw)
	if s == "" || strings.ContainsRune(s, '\x00') {
		return true
	}
	slashed := strings.ReplaceAll(s, "\\", "/")
	if strings.HasPrefix(slashed, "/") {
		return true
	}
	for _, seg := range strings.Split(slashed, "/") {
		if seg == ".." {
			return true
		}
	}
	return false
}

func resolveRootDir(worktreeRoot string) (string, error) {
	if strings.TrimSpace(worktreeRoot) == "" {
		return "", errors.New("empty worktree root")
	}
	abs, err := filepath.Abs(worktreeRoot)
	if err != nil {
		return "", err
	}
	real, err := filepath.EvalSymlinks(abs)
	if err != nil {
		return "", err
	}
	st, err := os.Stat(real)
	if err != nil || !st.IsDir() {
		return "", errors.New("worktree root is not a directory")
	}
	return real, nil
}

func isWithinRoot(rootReal, target string) bool {
	rel, err := filepath.Rel(rootReal, target)
	if err != nil {
		return false
	}
	if rel == "." || rel == "" {
		return false
	}
	return rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

func resolveContainedFile(rootReal, rawRel string) (string, string, bool) {
	if hasRawUnsafePath(rawRel) {
		return "", "", false
	}
	norm := memory.NormalizePath(rawRel)
	if norm == "" || norm == "." || norm == ".." {
		return "", "", false
	}
	relFS := filepath.FromSlash(norm)
	if !filepath.IsLocal(relFS) {
		return "", "", false
	}
	candidate := filepath.Join(rootReal, relFS)
	fi, err := os.Lstat(candidate)
	if err != nil {
		return "", "", false
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
		return "", "", false
	}
	if fi.Size() > maxSourceFileBytes {
		return "", "", false
	}
	evalPath, err := filepath.EvalSymlinks(candidate)
	if err != nil {
		return "", "", false
	}
	if !isWithinRoot(rootReal, evalPath) {
		return "", "", false
	}
	return evalPath, norm, true
}

func resolveContainedDir(rootReal, rawRel string) (string, bool) {
	if hasRawUnsafePath(rawRel) {
		return "", false
	}
	norm := memory.NormalizePath(rawRel)
	if norm == "" || norm == "." || norm == ".." {
		return "", false
	}
	relFS := filepath.FromSlash(norm)
	if !filepath.IsLocal(relFS) {
		return "", false
	}
	candidate := filepath.Join(rootReal, relFS)
	fi, err := os.Lstat(candidate)
	if err != nil {
		return "", false
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
		return "", false
	}
	evalPath, err := filepath.EvalSymlinks(candidate)
	if err != nil {
		return "", false
	}
	if !isWithinRoot(rootReal, evalPath) {
		return "", false
	}
	return norm, true
}

func isGlobPath(p string) bool {
	return strings.ContainsAny(p, "*?[{")
}

func expandCandidateFiles(rootReal string, pathGlobs []string) []string {
	var files []string
	seen := make(map[string]struct{})
	add := func(rel string) bool {
		if len(files) >= maxCandidateFiles {
			return false
		}
		if _, dup := seen[rel]; dup {
			return false
		}
		seen[rel] = struct{}{}
		files = append(files, rel)
		return true
	}

	var globs []string
	// Pass 1: Process explicit literal files first so noisy globs cannot starve them.
	for _, raw := range pathGlobs {
		if hasRawUnsafePath(raw) {
			continue
		}
		g := memory.NormalizePath(raw)
		if g == "" {
			continue
		}
		if !isGlobPath(g) {
			if _, cleanRel, ok := resolveContainedFile(rootReal, g); ok {
				if isSupportedSourceExt(cleanRel) {
					add(cleanRel)
				}
				continue
			}
			if cleanDir, ok := resolveContainedDir(rootReal, g); ok {
				globs = append(globs, cleanDir+"/**")
			}
			continue
		}
		globs = append(globs, g)
	}

	if len(globs) == 0 || len(files) >= maxCandidateFiles {
		return files
	}

	// Pass 2: Expand globs with supported-extension and ignored-dir filtering BEFORE counting,
	// and fair per-glob capping so one large glob cannot abort subsequent pathGlobs.
	fsys := os.DirFS(rootReal)
	for idx, g := range globs {
		remainingBudget := maxCandidateFiles - len(files)
		if remainingBudget <= 0 {
			break
		}
		remainingGlobs := len(globs) - idx
		globLimit := (remainingBudget + remainingGlobs - 1) / remainingGlobs
		addedForGlob := 0
		_ = doublestar.GlobWalk(fsys, g, func(m string, d fs.DirEntry) error {
			if d.Type()&fs.ModeSymlink != 0 {
				return nil
			}
			if d.IsDir() {
				if isIgnoredPath(m) {
					return fs.SkipDir
				}
				return nil
			}
			if isIgnoredPath(m) || !isSupportedSourceExt(m) {
				return nil
			}
			_, cleanRel, ok := resolveContainedFile(rootReal, m)
			if !ok {
				return nil
			}
			if add(cleanRel) {
				addedForGlob++
				if addedForGlob >= globLimit || len(files) >= maxCandidateFiles {
					return errGlobLimitReached
				}
			}
			return nil
		})
	}
	return files
}
