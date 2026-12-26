package symcheck

import (
	"os"
	"path/filepath"
	"testing"
)

func TestGoASTCaptureAndSignatureDrift(t *testing.T) {
	dir := t.TempDir()
	srcPath := filepath.Join(dir, "pkg", "auth.go")
	if err := os.MkdirAll(filepath.Dir(srcPath), 0o755); err != nil {
		t.Fatal(err)
	}

	v1 := `package pkg

type Verifier struct {
	Key []byte
}

func (v *Verifier) CheckToken(raw string) error {
	return nil
}

func Helper(a int) int { return a + 1 }
`
	if err := os.WriteFile(srcPath, []byte(v1), 0o644); err != nil {
		t.Fatal(err)
	}

	anchors := CaptureAnchors(dir, []string{"pkg/**"}, []string{"CheckToken", "Helper"})
	if len(anchors) != 2 {
		t.Fatalf("expected 2 symbol anchors, got %+v", anchors)
	}

	// Body-only change must NOT trigger signature drift!
	v2 := `package pkg

type Verifier struct {
	Key []byte
}

func (v *Verifier) CheckToken(raw string) error {
	_ = raw
	return nil
}

func Helper(a int) int { return a * 2 }
`
	if err := os.WriteFile(srcPath, []byte(v2), 0o644); err != nil {
		t.Fatal(err)
	}
	if dr := VerifyAnchors(dir, anchors); len(dr.MissingSymbols) != 0 || len(dr.ChangedSignatures) != 0 {
		t.Fatalf("body-only edit should produce zero symbol drift, got %+v", dr)
	}

	// Change CheckToken signature & delete Helper -> must detect BOTH!
	v3 := `package pkg

type Verifier struct {
	Key []byte
}

func (v *Verifier) CheckToken(raw string, strict bool) error {
	return nil
}
`
	if err := os.WriteFile(srcPath, []byte(v3), 0o644); err != nil {
		t.Fatal(err)
	}
	dr := VerifyAnchors(dir, anchors)
	if len(dr.ChangedSignatures) != 1 || len(dr.MissingSymbols) != 1 {
		t.Fatalf("expected 1 changed signature and 1 missing symbol, got %+v", dr)
	}
}

func TestMultiLangSymbolExtract(t *testing.T) {
	dir := t.TempDir()
	pyFile := filepath.Join(dir, "worker.py")
	if err := os.WriteFile(pyFile, []byte("class Runner:\n    pass\n\ndef dispatch_job(job_id: str) -> bool:\n    return True\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	anchors := CaptureAnchors(dir, []string{"worker.py"}, []string{"dispatch_job", "Runner"})
	if len(anchors) != 2 {
		t.Fatalf("expected 2 python symbol anchors, got %+v", anchors)
	}
}
