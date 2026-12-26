package redact

import (
	"fmt"
	"regexp"
	"strings"
)

// Finding describes a detected credential or secret pattern without exposing its raw value.
type Finding struct {
	Rule          string `json:"rule"`
	HardBlock     bool   `json:"hard_block"`
	MatchLength   int    `json:"match_length"`
	RedactedLabel string `json:"redacted_label"`
}

type ruleSpec struct {
	name                 string
	hardBlock            bool
	allowPlaceholderSkip bool
	re                   *regexp.Regexp
	// valueGroup > 0 means replace only that capture group when redacting.
	valueGroup int
}

var rules = []ruleSpec{
	{
		name:      "private_key_pem",
		hardBlock: true,
		re:        regexp.MustCompile(`-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----`),
	},
	{
		name: "github_token",
		re:   regexp.MustCompile(`\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b|\bgithub_pat_[A-Za-z0-9_]{22,}\b`),
	},
	{
		name: "aws_access_key",
		re:   regexp.MustCompile(`\b(?:AKIA|ASIA)[0-9A-Z]{16}\b`),
	},
	{
		name: "anthropic_key",
		re:   regexp.MustCompile(`\bsk-ant-[A-Za-z0-9_-]{20,}\b`),
	},
	{
		name: "openai_or_stripe_key",
		re:   regexp.MustCompile(`\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}\b|\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}\b`),
	},
	{
		name: "google_api_key",
		re:   regexp.MustCompile(`\bAIza[0-9A-Za-z_-]{35}\b`),
	},
	{
		name: "slack_token",
		re:   regexp.MustCompile(`\bxox[baprs]-[0-9A-Za-z-]{10,}\b`),
	},
	{
		name: "telegram_bot_token",
		re:   regexp.MustCompile(`\b[0-9]{8,10}:[A-Za-z0-9_-]{35}\b`),
	},
	{
		name: "jwt_token",
		re:   regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b`),
	},
	{
		name:                 "bearer_token",
		allowPlaceholderSkip: true,
		re:                   regexp.MustCompile(`(?i)\bBearer\s+([A-Za-z0-9._~+/=-]{16,})`),
		valueGroup:           1,
	},
	{
		name:                 "url_credentials",
		allowPlaceholderSkip: true,
		re:                   regexp.MustCompile(`\b(?:https?|postgres(?:ql)?|mysql|redis|amqp|mongodb(?:\+srv)?)://[^/\s:@]{1,64}:([^/\s@]{4,128})@`),
		valueGroup:           1,
	},
	{
		name:                 "secret_assignment",
		allowPlaceholderSkip: true,
		re:                   regexp.MustCompile(`(?i)\b(?:api[_-]?key|access[_-]?token|auth[_-]?token|refresh[_-]?token|client[_-]?secret|db[_-]?password|password|passwd|secret[_-]?key)\b\s*[:=]\s*["']?([^\s"',;]{8,128})["']?`),
		valueGroup:           1,
	},
}

var safePlaceholders = []string{
	"redacted",
	"changeme",
	"placeholder",
	"example",
	"your_",
	"your-",
	"dummy",
	"fake",
	"test_token",
	"test-token",
	"xxxx",
	"****",
	"<",
	"${",
	"os.getenv",
	"process.env",
}

func isSafePlaceholder(val string) bool {
	low := strings.ToLower(strings.TrimSpace(val))
	if low == "" {
		return true
	}
	if strings.HasPrefix(low, "[redacted:") {
		return true
	}
	for _, p := range safePlaceholders {
		if strings.Contains(low, p) {
			return true
		}
	}
	return false
}

// Scan inspects text and returns all detected credential findings without echoing raw values.
func Scan(text string) []Finding {
	if text == "" {
		return nil
	}
	var findings []Finding
	for _, r := range rules {
		if r.valueGroup > 0 {
			matches := r.re.FindAllStringSubmatch(text, -1)
			for _, m := range matches {
				if len(m) <= r.valueGroup {
					continue
				}
				val := m[r.valueGroup]
				if r.allowPlaceholderSkip && isSafePlaceholder(val) {
					continue
				}
				findings = append(findings, Finding{
					Rule:          r.name,
					HardBlock:     r.hardBlock,
					MatchLength:   len(val),
					RedactedLabel: fmt.Sprintf("[REDACTED:%s]", r.name),
				})
			}
			continue
		}
		matches := r.re.FindAllString(text, -1)
		for _, m := range matches {
			if r.allowPlaceholderSkip && isSafePlaceholder(m) {
				continue
			}
			findings = append(findings, Finding{
				Rule:          r.name,
				HardBlock:     r.hardBlock,
				MatchLength:   len(m),
				RedactedLabel: fmt.Sprintf("[REDACTED:%s]", r.name),
			})
		}
	}
	return findings
}

// GuardResult holds the outcome of running the secret firewall on a piece of text.
type GuardResult struct {
	Text        string
	Findings    []Finding
	HardBlocked bool
}

// Check runs the secret firewall. When allowRedact is false, any finding causes an error.
// Unredactable patterns such as PEM private keys are always rejected.
func Check(text string, allowRedact bool) (GuardResult, error) {
	findings := Scan(text)
	if len(findings) == 0 {
		return GuardResult{Text: text}, nil
	}
	hardBlocked := false
	ruleNames := make([]string, 0, len(findings))
	seen := make(map[string]struct{}, len(findings))
	for _, f := range findings {
		if f.HardBlock {
			hardBlocked = true
		}
		if _, ok := seen[f.Rule]; !ok {
			seen[f.Rule] = struct{}{}
			ruleNames = append(ruleNames, f.Rule)
		}
	}
	if hardBlocked {
		return GuardResult{Findings: findings, HardBlocked: true}, fmt.Errorf("blocked unredactable secret material (%s)", strings.Join(ruleNames, ", "))
	}
	if !allowRedact {
		return GuardResult{Findings: findings}, fmt.Errorf("secret firewall rejected input (%s); remove credentials or pass --redact", strings.Join(ruleNames, ", "))
	}

	out := text
	for _, r := range rules {
		if r.hardBlock {
			continue
		}
		label := fmt.Sprintf("[REDACTED:%s]", r.name)
		if r.valueGroup > 0 {
			out = replaceSubmatch(r.re, out, r.valueGroup, label, r.allowPlaceholderSkip)
		} else {
			out = r.re.ReplaceAllStringFunc(out, func(m string) string {
				if r.allowPlaceholderSkip && isSafePlaceholder(m) {
					return m
				}
				return label
			})
		}
	}
	return GuardResult{Text: out, Findings: findings}, nil
}

func replaceSubmatch(re *regexp.Regexp, src string, group int, replacement string, skipPlaceholders bool) string {
	idxs := re.FindAllStringSubmatchIndex(src, -1)
	if len(idxs) == 0 {
		return src
	}
	var b strings.Builder
	last := 0
	for _, loc := range idxs {
		if len(loc) <= group*2+1 {
			continue
		}
		gs, ge := loc[group*2], loc[group*2+1]
		if gs < 0 || ge < 0 {
			continue
		}
		val := src[gs:ge]
		if skipPlaceholders && isSafePlaceholder(val) {
			continue
		}
		b.WriteString(src[last:gs])
		b.WriteString(replacement)
		last = ge
	}
	b.WriteString(src[last:])
	return b.String()
}
