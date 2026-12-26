package redact

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
)

// Finding describes a detected credential or secret pattern without exposing its raw value.
type Finding struct {
	Rule          string `json:"rule"`
	HardBlock     bool   `json:"hard_block"`
	MatchLength   int    `json:"match_length"`
	RedactedLabel string `json:"redacted_label"`
}

type boundaryMode int

const (
	boundaryNone boundaryMode = iota
	boundaryWord
	boundaryHyphenToken
	boundaryTelegram
)

type ruleSpec struct {
	name                 string
	hardBlock            bool
	allowPlaceholderSkip bool
	re                   *regexp.Regexp
	// valueGroup > 0 means replace only that capture group when redacting.
	valueGroup int
	boundary   boundaryMode
}

var rules = []ruleSpec{
	// Hard-block private keys (always rejected even when allowRedact=true).
	{
		name:      "private_key_pem",
		hardBlock: true,
		re:        regexp.MustCompile(`(?i)-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----`),
	},
	{
		name:      "age_secret_key",
		hardBlock: true,
		re:        regexp.MustCompile(`(?i)AGE-SECRET-KEY-1[A-Z0-9]{50,}`),
		boundary:  boundaryHyphenToken,
	},
	{
		name:      "putty_private_key",
		hardBlock: true,
		re:        regexp.MustCompile(`(?i)PuTTY-User-Key-File-[0-9]+:`),
	},

	// High-confidence provider tokens & webhooks (never placeholder-skipped).
	{
		name:     "github_token",
		re:       regexp.MustCompile(`(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{22,}`),
		boundary: boundaryWord,
	},
	{
		name:     "gitlab_token",
		re:       regexp.MustCompile(`glpat-[A-Za-z0-9_-]{20,}`),
		boundary: boundaryHyphenToken,
	},
	{
		name:     "aws_access_key",
		re:       regexp.MustCompile(`(?:AKIA|ASIA)[0-9A-Z]{16}`),
		boundary: boundaryWord,
	},
	{
		name:     "anthropic_key",
		re:       regexp.MustCompile(`sk-ant-[A-Za-z0-9_-]{20,}`),
		boundary: boundaryHyphenToken,
	},
	{
		name:     "openai_or_stripe_key",
		re:       regexp.MustCompile(`(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}|sk-(?:proj-)?[A-Za-z0-9_-]{20,}`),
		boundary: boundaryHyphenToken,
	},
	{
		name:     "google_api_key",
		re:       regexp.MustCompile(`AIza[0-9A-Za-z_-]{35}`),
		boundary: boundaryHyphenToken,
	},
	{
		name:     "slack_token",
		re:       regexp.MustCompile(`xox[baprs]-[0-9A-Za-z-]{10,}`),
		boundary: boundaryHyphenToken,
	},
	{
		name: "slack_webhook",
		re:   regexp.MustCompile(`https://hooks\.slack\.com/services/T[A-Z0-9]{8,}/B[A-Z0-9]{8,}/[A-Za-z0-9]{20,}`),
	},
	{
		name: "discord_webhook",
		re:   regexp.MustCompile(`https://(?:(?:ptb|canary)\.)?discord(?:app)?\.com/api/webhooks/[0-9]{16,20}/[A-Za-z0-9_-]{50,}`),
	},
	{
		name:     "telegram_bot_token",
		re:       regexp.MustCompile(`[0-9]{8,10}:[A-Za-z0-9_-]{35}`),
		boundary: boundaryTelegram,
	},
	{
		name:     "npm_token",
		re:       regexp.MustCompile(`npm_[A-Za-z0-9]{30,}`),
		boundary: boundaryWord,
	},
	{
		name:     "pypi_token",
		re:       regexp.MustCompile(`pypi-[A-Za-z0-9_-]{40,}`),
		boundary: boundaryHyphenToken,
	},
	{
		name:     "sendgrid_key",
		re:       regexp.MustCompile(`SG\.[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{30,}`),
		boundary: boundaryHyphenToken,
	},
	{
		name:     "huggingface_token",
		re:       regexp.MustCompile(`hf_[A-Za-z0-9]{30,}`),
		boundary: boundaryWord,
	},
	{
		name:     "jwt_token",
		re:       regexp.MustCompile(`eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}`),
		boundary: boundaryHyphenToken,
	},

	// Contextual credential headers and connection strings.
	{
		name:                 "bearer_token",
		allowPlaceholderSkip: true,
		re:                   regexp.MustCompile(`(?i)\bBearer\s+([A-Za-z0-9._~+/=-]{16,})`),
		valueGroup:           1,
	},
	{
		name:                 "basic_auth",
		allowPlaceholderSkip: true,
		re:                   regexp.MustCompile(`(?i)\b(?:Proxy-)?Authorization\s*:\s*Basic\s+([A-Za-z0-9+/=-]{8,})`),
		valueGroup:           1,
	},
	{
		name:                 "url_credentials",
		allowPlaceholderSkip: true,
		re:                   regexp.MustCompile(`(?i)\b(?:https?|postgres(?:ql)?|mysql|rediss?|amqps?|mongodb(?:\+srv)?|smtps?|s?ftp|wss?)://[^/\s:@]{0,64}:([^/\s]{4,})@[^\s/@"']+`),
		valueGroup:           1,
	},
}

var assignKeyNames = []string{
	"api[_-]?key",
	"access[_-]?token",
	"auth[_-]?token",
	"refresh[_-]?token",
	"client[_-]?secret",
	"secret[_-]?access[_-]?key",
	"secret[_-]?key",
	"private[_-]?key",
	"signing[_-]?key",
	"db[_-]?password",
	"password",
	"passwd",
	"secret",
	"token",
}

var assignKeyPattern = regexp.MustCompile(
	`(?i)(?:^|[^A-Za-z0-9_-])(?:\\?["'])?(?:[A-Za-z0-9_-]*[_-])?(?:` +
		strings.Join(assignKeyNames, "|") +
		`)(?:\\?["'])?\s*[:=]\s*`,
)

// Anchored full-value safe placeholder matchers (never loose substring checks).
var (
	redactedMarkerRe  = regexp.MustCompile(`^\[redacted(?::[a-z0-9_-]+)?\]$`)
	angleTemplateRe   = regexp.MustCompile(`^<[^<>\s]{1,64}>$`)
	dollarBraceVarRe  = regexp.MustCompile(`^\$\{[a-z0-9_.:-]+\}$`)
	dollarEnvVarRe    = regexp.MustCompile(`^\$[a-z_][a-z0-9_]*$`)
	mustacheVarRe     = regexp.MustCompile(`^\{\{[^}\s]{1,64}\}\}$`)
	osGetenvCallRe    = regexp.MustCompile(`^os\.getenv\([a-z0-9_'"\s-]*\)?$`)
	osEnvironCallRe   = regexp.MustCompile(`^os\.environ(?:\.get)?[\(\[][a-z0-9_'"\s,-]*[\)\]]?$`)
	processEnvRefRe   = regexp.MustCompile(`^process\.env(?:\.[a-z0-9_]+|\[['"][a-z0-9_]+['"]\])$`)
	repeatedMaskRe    = regexp.MustCompile(`^(?:x+|\*+|\.+|_+|-+)$`)
	yourPlaceholderRe = regexp.MustCompile(`^your[_-][a-z0-9_-]+$`)
)

var exactSafePlaceholders = map[string]struct{}{
	"redacted":       {},
	"changeme":       {},
	"change-me":      {},
	"change_me":      {},
	"placeholder":    {},
	"example":        {},
	"example-token":  {},
	"example_token":  {},
	"example-key":    {},
	"example_key":    {},
	"example-secret": {},
	"example_secret": {},
	"dummy":          {},
	"dummy-token":    {},
	"dummy_token":    {},
	"fake":           {},
	"fake-token":     {},
	"fake_token":     {},
	"test_token":     {},
	"test-token":     {},
	"test_key":       {},
	"test-key":       {},
	"test_secret":    {},
	"test-secret":    {},
	"test_password":  {},
	"test-password":  {},
	"secret_here":    {},
	"token_here":     {},
	"password_here":  {},
	"replace_me":     {},
	"replace-me":     {},
	"undefined":      {},
}

func isSafePlaceholder(val string) bool {
	low := strings.ToLower(strings.TrimSpace(val))
	if low == "" {
		return true
	}
	if _, ok := exactSafePlaceholders[low]; ok {
		return true
	}
	if redactedMarkerRe.MatchString(low) ||
		angleTemplateRe.MatchString(low) ||
		dollarBraceVarRe.MatchString(low) ||
		dollarEnvVarRe.MatchString(low) ||
		mustacheVarRe.MatchString(low) ||
		osGetenvCallRe.MatchString(low) ||
		osEnvironCallRe.MatchString(low) ||
		processEnvRefRe.MatchString(low) ||
		repeatedMaskRe.MatchString(low) ||
		yourPlaceholderRe.MatchString(low) {
		return true
	}
	return false
}

type matchedSpan struct {
	start     int
	end       int
	rule      string
	hardBlock bool
	order     int
}

func isAlphaNum(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
}

func isWordChar(c byte) bool {
	return isAlphaNum(c) || c == '_'
}

func isHyphenTokenChar(c byte) bool {
	return isWordChar(c) || c == '-'
}

func checkBoundary(text string, start, end int, mode boundaryMode) bool {
	switch mode {
	case boundaryNone:
		return true
	case boundaryWord:
		if start > 0 && isWordChar(text[start-1]) {
			return false
		}
		if end < len(text) && isWordChar(text[end]) {
			return false
		}
		return true
	case boundaryHyphenToken:
		if start > 0 && isWordChar(text[start-1]) {
			return false
		}
		if end < len(text) && isHyphenTokenChar(text[end]) {
			return false
		}
		return true
	case boundaryTelegram:
		if end < len(text) && isHyphenTokenChar(text[end]) {
			return false
		}
		if start == 0 || !isWordChar(text[start-1]) {
			return true
		}
		// Allow Telegram Bot API URL form: .../bot<id>:<secret>/...
		if start >= 3 && strings.EqualFold(text[start-3:start], "bot") {
			if start == 3 || !isAlphaNum(text[start-4]) {
				return true
			}
		}
		return false
	default:
		return true
	}
}

func collectMatches(text string) ([]Finding, []matchedSpan) {
	if text == "" {
		return nil, nil
	}
	var findings []Finding
	var spans []matchedSpan

	for ruleIdx, r := range rules {
		if r.valueGroup > 0 {
			idxs := r.re.FindAllStringSubmatchIndex(text, -1)
			for _, loc := range idxs {
				if len(loc) <= r.valueGroup*2+1 {
					continue
				}
				gs, ge := loc[r.valueGroup*2], loc[r.valueGroup*2+1]
				if gs < 0 || ge < 0 || ge <= gs {
					continue
				}
				val := text[gs:ge]
				if r.allowPlaceholderSkip && isSafePlaceholder(val) {
					continue
				}
				findings = append(findings, Finding{
					Rule:          r.name,
					HardBlock:     r.hardBlock,
					MatchLength:   len(val),
					RedactedLabel: fmt.Sprintf("[REDACTED:%s]", r.name),
				})
				spans = append(spans, matchedSpan{
					start:     gs,
					end:       ge,
					rule:      r.name,
					hardBlock: r.hardBlock,
					order:     ruleIdx,
				})
			}
			continue
		}

		idxs := r.re.FindAllStringIndex(text, -1)
		for _, loc := range idxs {
			gs, ge := loc[0], loc[1]
			if gs < 0 || ge <= gs {
				continue
			}
			if !checkBoundary(text, gs, ge, r.boundary) {
				continue
			}
			val := text[gs:ge]
			if r.allowPlaceholderSkip && isSafePlaceholder(val) {
				continue
			}
			findings = append(findings, Finding{
				Rule:          r.name,
				HardBlock:     r.hardBlock,
				MatchLength:   len(val),
				RedactedLabel: fmt.Sprintf("[REDACTED:%s]", r.name),
			})
			spans = append(spans, matchedSpan{
				start:     gs,
				end:       ge,
				rule:      r.name,
				hardBlock: r.hardBlock,
				order:     ruleIdx,
			})
		}
	}

	assignOrder := len(rules)
	assignSpans := scanSecretAssignments(text, assignOrder)
	for _, sp := range assignSpans {
		findings = append(findings, Finding{
			Rule:          sp.rule,
			HardBlock:     false,
			MatchLength:   sp.end - sp.start,
			RedactedLabel: fmt.Sprintf("[REDACTED:%s]", sp.rule),
		})
		spans = append(spans, sp)
	}

	return findings, spans
}

func scanSecretAssignments(text string, order int) []matchedSpan {
	locs := assignKeyPattern.FindAllStringIndex(text, -1)
	if len(locs) == 0 {
		return nil
	}
	var out []matchedSpan
	for _, loc := range locs {
		valStart := loc[1]
		if valStart >= len(text) {
			continue
		}
		gs, ge, ok := extractAssignedValueSpan(text, valStart)
		if !ok || ge-gs < 8 {
			continue
		}
		val := text[gs:ge]
		if isSafePlaceholder(val) {
			continue
		}
		out = append(out, matchedSpan{
			start: gs,
			end:   ge,
			rule:  "secret_assignment",
			order: order,
		})
	}
	return out
}

func extractAssignedValueSpan(text string, pos int) (int, int, bool) {
	n := len(text)
	if pos >= n {
		return 0, 0, false
	}

	// Case 1: Escaped double-quoted value inside escaped JSON (\"...\").
	if pos+1 < n && text[pos] == '\\' && text[pos+1] == '"' {
		start := pos + 2
		i := start
		for i < n {
			if text[i] == '\r' || text[i] == '\n' {
				break
			}
			if text[i] == '\\' && i+1 < n {
				if text[i+1] == '"' {
					return start, i, true
				}
				i += 2
				continue
			}
			i++
		}
		return start, i, i > start
	}

	// Case 2: Double-quoted or single-quoted value (no 128-char cap; allows spaces, ';', ',', '@').
	if text[pos] == '"' || text[pos] == '\'' {
		quote := text[pos]
		start := pos + 1
		i := start
		for i < n {
			ch := text[i]
			if ch == '\r' || ch == '\n' {
				break
			}
			if ch == '\\' && i+1 < n {
				i += 2
				continue
			}
			if ch == quote {
				return start, i, true
			}
			i++
		}
		return start, i, i > start
	}

	// Case 3: Already-redacted marker token [REDACTED:...].
	if strings.HasPrefix(text[pos:], "[REDACTED:") {
		if closeIdx := strings.IndexByte(text[pos:], ']'); closeIdx > 0 {
			return pos, pos + closeIdx + 1, true
		}
	}

	// Case 4: Safe env lookup calls (os.Getenv("..."), os.environ[...], process.env[...])
	// so quotes/parens inside the call expression are kept intact for placeholder checking.
	remLow := strings.ToLower(text[pos:])
	if strings.HasPrefix(remLow, "os.getenv(") ||
		strings.HasPrefix(remLow, "os.environ") ||
		strings.HasPrefix(remLow, "process.env") {
		i := pos
		parenBal := 0
		for i < n {
			ch := text[i]
			if ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n' || ch == ',' || ch == ';' || ch == '}' {
				break
			}
			if ch == '(' {
				parenBal++
			} else if ch == ')' {
				if parenBal == 0 {
					break
				}
				parenBal--
			}
			i++
		}
		return pos, i, i > pos
	}

	// Case 5: Unquoted value (no 128-char cap; stops at delimiters and XML closing tags).
	i := pos
	braceBal := 0
	for i < n {
		ch := text[i]
		if ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n' ||
			ch == '"' || ch == '\'' || ch == ',' || ch == ';' ||
			ch == ']' || ch == ')' {
			break
		}
		if ch == '{' {
			braceBal++
		} else if ch == '}' {
			if braceBal == 0 {
				break
			}
			braceBal--
		}
		// Stop before XML/HTML closing tag "</..." when value does not start with '<'.
		if ch == '<' && i > pos && i+1 < n && text[i+1] == '/' {
			break
		}
		i++
	}
	end := i
	// Trim trailing '>' on unquoted XML attributes like <tag attr=val>
	// when the value is not a <placeholder> template.
	if end > pos && text[pos] != '<' {
		for end > pos && text[end-1] == '>' {
			end--
		}
	}
	return pos, end, end > pos
}

// Scan inspects text and returns all detected credential findings without echoing raw values.
func Scan(text string) []Finding {
	findings, _ := collectMatches(text)
	return findings
}

// GuardResult holds the outcome of running the secret firewall on a piece of text.
type GuardResult struct {
	Text        string
	Findings    []Finding
	HardBlocked bool
}

// Check runs the secret firewall. When allowRedact is false, any finding causes an error.
// Unredactable patterns such as PEM/PGP/age/PuTTY private keys are always rejected.
func Check(text string, allowRedact bool) (GuardResult, error) {
	findings, spans := collectMatches(text)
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

	out := applyRedactionSpans(text, spans)
	// Verify post-redaction invariant: redacted output must have zero remaining findings.
	for pass := 0; pass < 2; pass++ {
		remFindings, remSpans := collectMatches(out)
		if len(remFindings) == 0 {
			return GuardResult{Text: out, Findings: findings}, nil
		}
		for _, f := range remFindings {
			if f.HardBlock {
				return GuardResult{Findings: findings, HardBlocked: true}, fmt.Errorf("blocked unredactable secret material (%s)", f.Rule)
			}
		}
		next := applyRedactionSpans(out, remSpans)
		if next == out {
			break
		}
		out = next
	}
	if rem := Scan(out); len(rem) > 0 {
		return GuardResult{Findings: findings}, fmt.Errorf("secret redaction failed to sanitize all findings (%d remaining)", len(rem))
	}
	return GuardResult{Text: out, Findings: findings}, nil
}

func applyRedactionSpans(text string, spans []matchedSpan) string {
	redactable := make([]matchedSpan, 0, len(spans))
	for _, sp := range spans {
		if sp.hardBlock || sp.end <= sp.start {
			continue
		}
		redactable = append(redactable, sp)
	}
	if len(redactable) == 0 {
		return text
	}

	// Sort by start ASC, wider span (end DESC) first so enclosing contextual rules
	// (secret_assignment / url_credentials) absorb nested token matches, then rule order ASC.
	sort.Slice(redactable, func(i, j int) bool {
		if redactable[i].start != redactable[j].start {
			return redactable[i].start < redactable[j].start
		}
		if redactable[i].end != redactable[j].end {
			return redactable[i].end > redactable[j].end
		}
		return redactable[i].order < redactable[j].order
	})

	merged := make([]matchedSpan, 0, len(redactable))
	cur := redactable[0]
	for _, next := range redactable[1:] {
		if next.start < cur.end {
			if next.end > cur.end {
				cur.end = next.end
			}
			continue
		}
		merged = append(merged, cur)
		cur = next
	}
	merged = append(merged, cur)

	var b strings.Builder
	b.Grow(len(text))
	last := 0
	for _, sp := range merged {
		if sp.start < last {
			continue
		}
		b.WriteString(text[last:sp.start])
		b.WriteString("[REDACTED:")
		b.WriteString(sp.rule)
		b.WriteByte(']')
		last = sp.end
	}
	b.WriteString(text[last:])
	return b.String()
}
