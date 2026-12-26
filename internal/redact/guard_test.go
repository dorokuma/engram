package redact

import (
	"strings"
	"testing"
)

func TestGuardRejectsAndRedacts(t *testing.T) {
	ghToken := "ghp_" + "1234567890abcdefghij1234567890"
	sample := "Do not commit token " + ghToken + " into config"

	if _, err := Check(sample, false); err == nil {
		t.Fatal("expected strict mode to reject GitHub token")
	} else if strings.Contains(err.Error(), ghToken) {
		t.Fatal("error message must never echo raw secret value")
	}

	res, err := Check(sample, true)
	if err != nil {
		t.Fatalf("expected redact mode to succeed, got: %v", err)
	}
	if strings.Contains(res.Text, ghToken) {
		t.Fatal("redacted output still contains raw token")
	}
	if !strings.Contains(res.Text, "[REDACTED:github_token]") {
		t.Fatalf("expected redaction marker, got %q", res.Text)
	}
}

func TestGuardRejectsProviderTokensEvenWithExampleWord(t *testing.T) {
	cases := []struct {
		name string
		text string
	}{
		{"aws_canary", "Found " + "AKIA" + "IOSFODNN7EXAMPLE in debug output"},
		{"telegram", "Bot token " + "123456789:" + "ABCdefGHIjklMNOpqrSTUvwxYZ012345678"},
		{"google", "Key " + "AIza" + "SyDummy0123456789abcdefghijkLMNOPQR"},
		{"slack", "Hook " + "xoxb-" + "1234567890-abcdefEXAMPLE"},
		{"jwt", "eyJ" + "hbGciOiJIUzI1NiJ9." + "eyJ" + "zdWIiOiIxMjM0NTY3ODkwIn0.abcDEF1234567890"},
	}
	for _, tc := range cases {
		if _, err := Check(tc.text, false); err == nil {
			t.Errorf("%s: expected strict mode rejection", tc.name)
		}
		res, err := Check(tc.text, true)
		if err != nil {
			t.Errorf("%s: expected redact mode to succeed, got %v", tc.name, err)
		}
		if !strings.Contains(res.Text, "[REDACTED:") {
			t.Errorf("%s: expected redaction label in %q", tc.name, res.Text)
		}
	}
}

func TestGuardAlwaysBlocksPEM(t *testing.T) {
	pem := "-----BEGIN " + "OPENSSH PRIVATE KEY-----\nabcdef\n-----END OPENSSH PRIVATE KEY-----"
	if res, err := Check(pem, true); err == nil || !res.HardBlocked {
		t.Fatalf("expected PEM private key to be hard-blocked even with allowRedact=true")
	}
}

func TestGuardAllowsSafePlaceholdersAndDSNRedaction(t *testing.T) {
	safe := "Set API_KEY=<your_key> or use os.Getenv(API_KEY) in tests"
	if _, err := Check(safe, false); err != nil {
		t.Fatalf("expected safe placeholder to pass, got: %v", err)
	}

	dsn := "Connected via postgres://admin:s3cr3tPass99@db.internal:5432/app"
	res, err := Check(dsn, true)
	if err != nil {
		t.Fatalf("expected DSN redaction to succeed, got: %v", err)
	}
	if strings.Contains(res.Text, "s3cr3tPass99") {
		t.Fatalf("DSN password leaked: %q", res.Text)
	}
	if !strings.Contains(res.Text, "postgres://admin:[REDACTED:url_credentials]@db.internal:5432/app") {
		t.Fatalf("unexpected redacted DSN: %q", res.Text)
	}
}
