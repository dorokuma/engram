package symcheck

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dorokuma/engram/internal/memory"
)

func TestS1PathTraversalSymlinkEscapeAndSizeCap(t *testing.T) {
	parent := t.TempDir()
	worktree := filepath.Join(parent, "repo")
	outside := filepath.Join(parent, "outside")
	if err := os.MkdirAll(worktree, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(outside, 0o755); err != nil {
		t.Fatal(err)
	}

	outsidePy := filepath.Join(outside, "outside.py")
	if err := os.WriteFile(outsidePy, []byte("def outside_fn(x: int) -> int:\n    return x\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	// 1. Path traversal in VerifyAnchors must NOT read outside file (must report Missing, never ChangedSignatures).
	dr := VerifyAnchors(worktree, []memory.SymbolAnchor{
		{Path: "../outside/outside.py", Symbol: "outside_fn", Kind: "func", SigHash: "0000000000000000"},
	})
	if len(dr.ChangedSignatures) != 0 || len(dr.MissingSymbols) != 1 {
		t.Fatalf("expected traversal anchor to be rejected as missing (no oracle leak), got %+v", dr)
	}

	// 2. Symlink file pointing outside repo must be rejected by CaptureAnchors and VerifyAnchors.
	if err := os.Symlink(outsidePy, filepath.Join(worktree, "evil.py")); err != nil {
		t.Fatal(err)
	}
	if anc := CaptureAnchors(worktree, []string{"evil.py", "**"}, []string{"outside_fn"}); len(anc) != 0 {
		t.Fatalf("expected symlinked file to be rejected by CaptureAnchors, got %+v", anc)
	}
	drSym := VerifyAnchors(worktree, []memory.SymbolAnchor{
		{Path: "evil.py", Symbol: "outside_fn", Kind: "func", SigHash: "0000000000000000"},
	})
	if len(drSym.ChangedSignatures) != 0 || len(drSym.MissingSymbols) != 1 {
		t.Fatalf("expected symlinked file to be rejected by VerifyAnchors, got %+v", drSym)
	}

	// 3. Symlinked directory pointing outside repo must be rejected.
	if err := os.Symlink(outside, filepath.Join(worktree, "linked_dir")); err != nil {
		t.Fatal(err)
	}
	if anc := CaptureAnchors(worktree, []string{"linked_dir/outside.py", "linked_dir/**"}, []string{"outside_fn"}); len(anc) != 0 {
		t.Fatalf("expected symlinked dir escape to be rejected, got %+v", anc)
	}
	drDir := VerifyAnchors(worktree, []memory.SymbolAnchor{
		{Path: "linked_dir/outside.py", Symbol: "outside_fn", Kind: "func", SigHash: "0000000000000000"},
	})
	if len(drDir.ChangedSignatures) != 0 || len(drDir.MissingSymbols) != 1 {
		t.Fatalf("expected symlinked dir escape in VerifyAnchors to be rejected, got %+v", drDir)
	}

	// 4. File exceeding 2 MiB cap must be rejected safely.
	bigFile := filepath.Join(worktree, "huge.py")
	payload := "def huge_fn():\n    pass\n#" + strings.Repeat("a", maxSourceFileBytes+100) + "\n"
	if err := os.WriteFile(bigFile, []byte(payload), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := ExtractFileSymbols(bigFile, "huge.py"); err == nil {
		t.Fatal("expected ExtractFileSymbols to reject >2 MiB file")
	}
	if anc := CaptureAnchors(worktree, []string{"huge.py"}, []string{"huge_fn"}); len(anc) != 0 {
		t.Fatalf("expected CaptureAnchors to skip >2 MiB file, got %+v", anc)
	}
}

func TestS2DuplicateSymbolNamesAndGoMethodVsFuncCollision(t *testing.T) {
	dir := t.TempDir()

	// 1. Python file with two classes defining `run` with different signatures must NOT report false drift.
	pyPath := filepath.Join(dir, "worker.py")
	pySrc := `class Fast:
    def run(self, x: int) -> bool:
        return True

class Slow:
    def run(self, x: int, timeout: float) -> bool:
        return False
`
	if err := os.WriteFile(pyPath, []byte(pySrc), 0o644); err != nil {
		t.Fatal(err)
	}
	pyAnchors := CaptureAnchors(dir, []string{"worker.py"}, []string{"run"})
	if len(pyAnchors) == 0 {
		t.Fatal("expected run anchor captured in worker.py")
	}
	if dr := VerifyAnchors(dir, pyAnchors); len(dr.MissingSymbols) != 0 || len(dr.ChangedSignatures) != 0 {
		t.Fatalf("unmodified worker.py with duplicate method names must have zero drift, got %+v", dr)
	}

	// 2. Go top-level `func Close()` deleted while `func (s *Store) Close()` exists -> must report Missing, NOT ChangedSignatures!
	goPath := filepath.Join(dir, "store.go")
	v1 := `package store

type Store struct{}

func Close() error { return nil }

func (s *Store) Close() error { return nil }
`
	if err := os.WriteFile(goPath, []byte(v1), 0o644); err != nil {
		t.Fatal(err)
	}
	anchors := CaptureAnchors(dir, []string{"store.go"}, []string{"Close"})
	// Find the top-level func Close anchor specifically.
	var funcClose []memory.SymbolAnchor
	for _, a := range anchors {
		if a.Symbol == "Close" && a.Kind == "func" {
			funcClose = append(funcClose, a)
		}
	}
	if len(funcClose) != 1 {
		t.Fatalf("expected top-level func Close anchor, got %+v", anchors)
	}

	v2 := `package store

type Store struct{}

func (s *Store) Close() error { return nil }
`
	if err := os.WriteFile(goPath, []byte(v2), 0o644); err != nil {
		t.Fatal(err)
	}
	dr := VerifyAnchors(dir, funcClose)
	if len(dr.MissingSymbols) != 1 || dr.MissingSymbols[0] != "store.go:Close" || len(dr.ChangedSignatures) != 0 {
		t.Fatalf("deleting top-level func Close while Store.Close remains must report Missing, got %+v", dr)
	}
}

func TestS3CandidateExpansionFiltersNonCodeIgnoredDirsAndBraceGlobs(t *testing.T) {
	dir := t.TempDir()

	// Create 205 unsupported .md files in docs/ and 205 files in vendor/ & node_modules/.
	docsDir := filepath.Join(dir, "docs")
	vendorDir := filepath.Join(dir, "vendor", "lib")
	nmDir := filepath.Join(dir, "node_modules", "pkg")
	for _, d := range []string{docsDir, vendorDir, nmDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for i := 0; i < 205; i++ {
		if err := os.WriteFile(filepath.Join(docsDir, fmt.Sprintf("doc_%03d.md", i)), []byte("# doc\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(vendorDir, fmt.Sprintf("v_%03d.go", i)), []byte("package lib\nfunc Vendored() {}\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(nmDir, fmt.Sprintf("m_%03d.js", i)), []byte("function ignoredMod() {}\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(dir, "target.go"), []byte("package main\nfunc Target() {}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "other.go"), []byte("package main\nfunc Other() {}\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	// 1. docs/** with 205 .md files must NOT starve target.go.
	a1 := CaptureAnchors(dir, []string{"docs/**", "target.go"}, []string{"Target"})
	if len(a1) != 1 || a1[0].Symbol != "Target" {
		t.Fatalf("docs/** starved literal target.go: got %+v", a1)
	}

	// 2. Repo-wide "**" must skip vendor/ and node_modules/ before counting and find Target.
	a2 := CaptureAnchors(dir, []string{"**"}, []string{"Target", "Vendored", "ignoredMod"})
	if len(a2) != 1 || a2[0].Symbol != "Target" {
		t.Fatalf("** should find Target and ignore vendor/node_modules, got %+v", a2)
	}

	// 3. Brace glob "{target,other}.go" must expand and find both symbols.
	a3 := CaptureAnchors(dir, []string{"{target,other}.go"}, []string{"Target", "Other"})
	if len(a3) != 2 {
		t.Fatalf("brace glob {target,other}.go expected 2 anchors, got %+v", a3)
	}

	// 4. Multiple code globs: first glob with 220 .go files must NOT abort second glob.
	bigDir := filepath.Join(dir, "big")
	smallDir := filepath.Join(dir, "small")
	if err := os.MkdirAll(bigDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(smallDir, 0o755); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 220; i++ {
		if err := os.WriteFile(filepath.Join(bigDir, fmt.Sprintf("b_%03d.go", i)), []byte("package big\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(smallDir, "keep.go"), []byte("package small\nfunc KeepMe() {}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	a4 := CaptureAnchors(dir, []string{"big/**", "small/**"}, []string{"KeepMe"})
	if len(a4) != 1 || a4[0].Symbol != "KeepMe" {
		t.Fatalf("large first glob starved second glob small/**: got %+v", a4)
	}
}

func TestS4MultilineGenericsModifiersCommentsAndBodies(t *testing.T) {
	dir := t.TempDir()

	// 1. TypeScript: multiline Prettier-wrapped, generics, block comments, inline comments, body edits.
	tsPath := filepath.Join(dir, "auth.ts")
	tsV1 := `/*
export function commentedOut(a: string): void {}
*/
export async function verifyToken(
  token: string,
  strict: boolean,
): Promise<boolean> { // inline comment v1
  return strict && token.length > 0;
}

export function parse<T>(raw: string): T { return JSON.parse(raw); }
`
	if err := os.WriteFile(tsPath, []byte(tsV1), 0o644); err != nil {
		t.Fatal(err)
	}
	tsAnchors := CaptureAnchors(dir, []string{"auth.ts"}, []string{"verifyToken", "parse", "commentedOut"})
	if len(tsAnchors) != 2 {
		t.Fatalf("expected 2 TS anchors (excluding block comment), got %+v", tsAnchors)
	}

	// Reflow verifyToken to single line, change inline comment and body -> ZERO signature drift!
	tsV2 := `export async function verifyToken(token: string, strict: boolean): Promise<boolean> { // different comment
  return false;
}

export function parse<T>(raw: string): T { return JSON.parse(raw.trim()); }
`
	if err := os.WriteFile(tsPath, []byte(tsV2), 0o644); err != nil {
		t.Fatal(err)
	}
	if dr := VerifyAnchors(dir, tsAnchors); len(dr.MissingSymbols) != 0 || len(dr.ChangedSignatures) != 0 {
		t.Fatalf("TS reflow + comment/body edit must produce zero drift, got %+v", dr)
	}

	// 2. Python: Black-wrapped multiline, 3.12 generic [T], docstrings ignored, one-liner body ignored.
	pyPath := filepath.Join(dir, "jobs.py")
	pyV1 := `"""
def fake_in_docstring(x: int) -> None:
    pass
"""

def dispatch_job(
    job_id: str,
    retries: int = 3,
) -> bool: # comment v1
    return True

def decode[T](raw: bytes) -> T: return raw
`
	if err := os.WriteFile(pyPath, []byte(pyV1), 0o644); err != nil {
		t.Fatal(err)
	}
	pyAnchors := CaptureAnchors(dir, []string{"jobs.py"}, []string{"dispatch_job", "decode", "fake_in_docstring"})
	if len(pyAnchors) != 2 {
		t.Fatalf("expected 2 Python anchors (excluding docstring), got %+v", pyAnchors)
	}
	pyV2 := `def dispatch_job(job_id: str, retries: int = 3) -> bool: # comment v2
    return False

def decode[T](raw: bytes) -> T: return raw.strip()
`
	if err := os.WriteFile(pyPath, []byte(pyV2), 0o644); err != nil {
		t.Fatal(err)
	}
	if dr := VerifyAnchors(dir, pyAnchors); len(dr.MissingSymbols) != 0 || len(dr.ChangedSignatures) != 0 {
		t.Fatalf("Python reflow + comment/body edit must produce zero drift, got %+v", dr)
	}

	// 3. Rust: modifiers (pub(crate), unsafe, const, extern "C"), lifetimes, multiline params.
	rsPath := filepath.Join(dir, "crypto.rs")
	rsV1 := `/*
pub fn ignored_rust() {}
*/
pub(crate) unsafe const extern "C" fn fast_hash<'a, T>(
    data: &'a [u8],
    seed: T,
) -> u64 {
    0
}
`
	if err := os.WriteFile(rsPath, []byte(rsV1), 0o644); err != nil {
		t.Fatal(err)
	}
	rsAnchors := CaptureAnchors(dir, []string{"crypto.rs"}, []string{"fast_hash", "ignored_rust"})
	if len(rsAnchors) != 1 || rsAnchors[0].Symbol != "fast_hash" {
		t.Fatalf("expected 1 Rust anchor fast_hash, got %+v", rsAnchors)
	}
	// Mutating line 2 parameter type MUST trigger ChangedSignatures!
	rsV2 := `pub(crate) unsafe const extern "C" fn fast_hash<'a, T>(
    data: &'a [u16],
    seed: T,
) -> u64 {
    0
}
`
	if err := os.WriteFile(rsPath, []byte(rsV2), 0o644); err != nil {
		t.Fatal(err)
	}
	if dr := VerifyAnchors(dir, rsAnchors); len(dr.ChangedSignatures) != 1 {
		t.Fatalf("Rust line-2 param change must trigger ChangedSignatures, got %+v", dr)
	}

	// 4. Shell: `function foo {` syntax & body edits ignored.
	shPath := filepath.Join(dir, "deploy.sh")
	if err := os.WriteFile(shPath, []byte("function deploy_app { echo v1; } # note\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	shAnchors := CaptureAnchors(dir, []string{"deploy.sh"}, []string{"deploy_app"})
	if len(shAnchors) != 1 || shAnchors[0].Symbol != "deploy_app" {
		t.Fatalf("expected shell `function deploy_app {` anchor, got %+v", shAnchors)
	}
	if err := os.WriteFile(shPath, []byte("function deploy_app { echo v2; } # updated\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if dr := VerifyAnchors(dir, shAnchors); len(dr.MissingSymbols) != 0 || len(dr.ChangedSignatures) != 0 {
		t.Fatalf("shell body/comment edit must produce zero drift, got %+v", dr)
	}
}

func TestS5GoASTReflowValueSpecIotaAndParenReceiver(t *testing.T) {
	dir := t.TempDir()
	goPath := filepath.Join(dir, "engine.go")

	v1 := `package engine

type Store struct{}

func (s (*Store)) Close() error { return nil }

func Process(a int, b string) error { return nil }

var X, Y = 1, 2

const (
	StateInit = iota
	StateReady
)
`
	if err := os.WriteFile(goPath, []byte(v1), 0o644); err != nil {
		t.Fatal(err)
	}

	anchors := CaptureAnchors(dir, []string{"engine.go"}, []string{"Store.Close", "Process", "X", "Y", "StateInit", "StateReady"})
	byName := make(map[string]memory.SymbolAnchor, len(anchors))
	for _, a := range anchors {
		byName[a.Symbol] = a
	}
	if got, ok := byName["Store.Close"]; !ok || got.Kind != "method" {
		t.Fatalf("expected parenthesized receiver method Store.Close, got %+v", anchors)
	}

	// 1. Multiline signature reflow of Process + editing Y (not X) + inserting iota entry before StateReady.
	v2 := `package engine

type Store struct{}

func (s (*Store)) Close() error { return nil }

func Process(
	a int,
	b string,
) error {
	return nil
}

var X, Y = 1, 999

const (
	StateInit = iota
	StateInserted
	StateReady
)
`
	if err := os.WriteFile(goPath, []byte(v2), 0o644); err != nil {
		t.Fatal(err)
	}

	// Process reflow must NOT drift.
	if dr := VerifyAnchors(dir, []memory.SymbolAnchor{byName["Process"]}); len(dr.ChangedSignatures) != 0 || len(dr.MissingSymbols) != 0 {
		t.Fatalf("Go multiline signature reflow caused false drift: %+v", dr)
	}
	// X must NOT drift when only Y changed; Y MUST drift.
	if dr := VerifyAnchors(dir, []memory.SymbolAnchor{byName["X"]}); len(dr.ChangedSignatures) != 0 {
		t.Fatalf("editing Y must not change X signature hash: %+v", dr)
	}
	if dr := VerifyAnchors(dir, []memory.SymbolAnchor{byName["Y"]}); len(dr.ChangedSignatures) != 1 {
		t.Fatalf("editing Y must trigger signature drift on Y: %+v", dr)
	}
	// StateInit stays at iota=0 (no drift); StateReady shifted from iota=1 to iota=2 (MUST drift!).
	if dr := VerifyAnchors(dir, []memory.SymbolAnchor{byName["StateInit"]}); len(dr.ChangedSignatures) != 0 {
		t.Fatalf("StateInit iota index unchanged; expected zero drift, got %+v", dr)
	}
	if dr := VerifyAnchors(dir, []memory.SymbolAnchor{byName["StateReady"]}); len(dr.ChangedSignatures) != 1 {
		t.Fatalf("iota shift on StateReady must trigger signature drift, got %+v", dr)
	}
}
