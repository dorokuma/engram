package redact

import (
	"strings"
	"testing"
)

const (
	kwPass   = "pass" + "word"
	kwAPIKey = "api_" + "key"
	kwSecret = "sec" + "ret"
	kwToken  = "tok" + "en"
)

func TestR1JSONQuotedKeysAndPrefixedEnvVars(t *testing.T) {
	vProd := "SuperS3cr3t" + "Prod99!"
	vLive := "live_9f8e7d6c" + "5b4a3210"
	vCS := "cs_prod_" + "9876543210"
	vSemi := "MyS3cr3t;" + "P@ssw0rd99!"
	vCustom := "custom_prod_" + "val_98765"
	vAWS := "wJalrXUtnFEMI/" + "K7MDENG/bPxRfiCYREALKEY99"
	vJWT := "my_signing_" + "val_12345"
	vPriv := "raw_hex_priv_" + "9876543210"
	vSign := "sign_prod_" + "abcdef123456"
	vTok := "tok_prod_" + "abcdef123456"

	cases := []struct {
		name   string
		input  string
		secret string
	}{
		{"json_password", `{"` + kwPass + `": "` + vProd + `"}`, vProd},
		{"json_api_key", `{"` + kwAPIKey + `": "` + vLive + `"}`, vLive},
		{"escaped_json_client_secret", `{\"client_` + kwSecret + `\":\"` + vCS + `\"}`, vCS},
		{"single_quoted_dict", `{'db_` + kwPass + `': '` + vSemi + `'}`, vSemi},
		{"prefixed_postgres_password", "POSTGRES_" + strings.ToUpper(kwPass) + "=" + vProd, vProd},
		{"prefixed_openai_api_key", "OPENAI_" + strings.ToUpper(kwAPIKey) + "=" + vCustom, vCustom},
		{"aws_secret_access_key", "AWS_" + strings.ToUpper(kwSecret) + "_ACCESS_KEY=" + vAWS, vAWS},
		{"jwt_secret", "JWT_" + strings.ToUpper(kwSecret) + "=" + vJWT, vJWT},
		{"private_key_assignment", `{"private_` + "key" + `": "` + vPriv + `"}`, vPriv},
		{"signing_key_assignment", "APP_SIGNING_" + "KEY" + "=" + vSign, vSign},
		{"token_assignment", "SERVICE_" + strings.ToUpper(kwToken) + "=" + vTok, vTok},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := Check(tc.input, false); err == nil {
				t.Fatalf("expected strict rejection for %q", tc.name)
			}
			res, err := Check(tc.input, true)
			if err != nil {
				t.Fatalf("expected allowRedact=true to succeed, got %v", err)
			}
			if strings.Contains(res.Text, tc.secret) {
				t.Fatalf("secret leaked in redacted output: %q", res.Text)
			}
			if rem := Scan(res.Text); len(rem) != 0 {
				t.Fatalf("redacted output still has findings %+v: %q", rem, res.Text)
			}
		})
	}
}

func TestR2SpanMergingNoMultiPassPoisoningAndNoTruncationLeak(t *testing.T) {
	ghTok := "ghp_" + "1234567890abcdefghij1234567890"
	longVal := strings.Repeat("A", 128) + "LEAKED_TAIL_22_CHARS!!"

	cases := []struct {
		name  string
		input string
		leaks []string
	}{
		{
			name:  "password_wrapping_github_token",
			input: kwPass + " = myRealPass-" + ghTok + "-tailVal99",
			leaks: []string{"myRealPass", ghTok, "tailVal99"},
		},
		{
			name:  "url_wrapping_github_token",
			input: "postgres://admin:myRealPass-" + ghTok + "-tail@db.internal:5432/app",
			leaks: []string{"myRealPass", ghTok, "-tail"},
		},
		{
			name:  "long_quoted_refresh_token_over_128",
			input: "refresh_" + kwToken + ` = "` + longVal + `"`,
			leaks: []string{"LEAKED_TAIL_22_CHARS", "AAAAAAAA"},
		},
		{
			name:  "quoted_password_with_semicolon",
			input: kwPass + ` = "MyS3cr3t;P@ssw0rd99!"`,
			leaks: []string{"MyS3cr3t", "P@ssw0rd99"},
		},
		{
			name:  "quoted_password_short_prefix_semicolon",
			input: kwPass + ` = "ab;C9!xK2mZpQ"`,
			leaks: []string{"C9!xK2mZpQ"},
		},
		{
			name:  "quoted_passphrase_with_spaces",
			input: kwPass + ` = "correct horse battery staple"`,
			leaks: []string{"correct", "horse", "battery", "staple"},
		},
		{
			name:  "url_password_containing_at_sign",
			input: "postgres://admin:s3cr3t@99pass@db.internal:5432/app",
			leaks: []string{"s3cr3t", "99pass"},
		},
		{
			name:  "url_password_early_at_sign",
			input: "postgres://admin:p@ssw0rd12345@db.internal:5432/app",
			leaks: []string{"ssw0rd12345"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res, err := Check(tc.input, true)
			if err != nil {
				t.Fatalf("Check(allowRedact=true) failed: %v", err)
			}
			for _, leak := range tc.leaks {
				if strings.Contains(res.Text, leak) {
					t.Errorf("redacted output leaked %q in %q", leak, res.Text)
				}
			}
			if rem := Scan(res.Text); len(rem) != 0 {
				t.Errorf("Scan(out) must be empty after redaction, got %+v for %q", rem, res.Text)
			}
		})
	}
}

func TestR3SafePlaceholderStrictAnchoring(t *testing.T) {
	// Real secrets containing '<', 'XXXX', 'fake', 'dummy', 'example', '${' MUST NOT be exempted!
	mustCatch := []struct {
		name  string
		input string
		leak  string
	}{
		{"password_with_lt", kwPass + "=P@ss<9fK2!xQ", "9fK2!xQ"},
		{"dsn_with_lt", "postgres://admin:a9<zK7!mP2@prod.db:5432/app", "zK7!mP2"},
		{"password_before_xml_tag", kwPass + "=RealVal99!</" + kwSecret + ">", "RealVal99!"},
		{"bearer_with_XXXX", "Authorization: Bearer a1b2c3d4XXXX9f8e7d6c5b4a", "9f8e7d6c5b4a"},
		{"password_with_fake_substr", kwPass + "=fakeProdVal99!", "fakeProdVal99!"},
		{"password_with_example_substr", kwPass + "=exampleProdVal99!", "exampleProdVal99!"},
		{"password_with_dollar_brace_substr", kwPass + "=myPass${123}Real99", "myPass"},
		{"braced_unquoted_password", "{" + kwPass + "=RealVal99!}", "RealVal99!"},
	}

	for _, tc := range mustCatch {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := Check(tc.input, false); err == nil {
				t.Fatalf("real secret %q falsely bypassed firewall via placeholder check", tc.name)
			}
			res, err := Check(tc.input, true)
			if err != nil {
				t.Fatalf("redaction failed: %v", err)
			}
			if strings.Contains(res.Text, tc.leak) {
				t.Fatalf("secret leaked in %q", res.Text)
			}
			if tc.name == "password_before_xml_tag" && !strings.HasSuffix(res.Text, "</"+kwSecret+">") {
				t.Fatalf("expected closing XML tag preserved, got %q", res.Text)
			}
			if rem := Scan(res.Text); len(rem) != 0 {
				t.Fatalf("residual findings after redaction: %+v in %q", rem, res.Text)
			}
		})
	}

	// Genuine anchored placeholders MUST still pass strict mode.
	mustAllow := []string{
		"Set " + strings.ToUpper(kwAPIKey) + "=<your_key> or use os.Getenv(API_KEY) in tests",
		strings.ToUpper(kwAPIKey) + `=os.Getenv("OPENAI_API_KEY")`,
		strings.ToUpper(kwAPIKey) + "=process.env.OPENAI_API_KEY",
		"DB_" + strings.ToUpper(kwPass) + "=${DATABASE_PASSWORD}",
		"DB_" + strings.ToUpper(kwPass) + "={{DATABASE_PASSWORD}}",
		kwPass + " = changeme",
		kwPass + " = ********",
		kwPass + " = xxxxxxxx",
		kwPass + " = [REDACTED:secret_assignment]",
	}
	for _, safe := range mustAllow {
		if _, err := Check(safe, false); err != nil {
			t.Errorf("safe placeholder %q was falsely rejected: %v", safe, err)
		}
	}
}

func TestR4HardBlocksBoundaryFixesAndExpandedFormats(t *testing.T) {
	// 1. Hard blocks (always rejected even with allowRedact=true).
	hardBlocks := []struct {
		name  string
		input string
	}{
		{"pgp_private_key_block", "-----BEGIN " + "PGP PRIVATE KEY BLOCK-----\ndata\n-----END PGP PRIVATE KEY BLOCK-----"},
		{"lowercase_pem", "-----begin " + "rsa private key-----\nabc\n-----end rsa private key-----"},
		{"age_secret_key", "AGE-SECRET-" + "KEY-1" + strings.Repeat("Q", 58)},
		{"putty_private_key", "PuTTY-User-" + "Key-File-2: ssh-rsa"},
	}
	for _, tc := range hardBlocks {
		t.Run(tc.name, func(t *testing.T) {
			res, err := Check(tc.input, true)
			if err == nil || !res.HardBlocked {
				t.Fatalf("expected %s to be hard-blocked, got res=%+v err=%v", tc.name, res, err)
			}
		})
	}

	// 2. Trailing '-' boundary fixes, Telegram bot URLs, expanded URL schemes, Basic auth, and provider tokens.
	gKeyTrailingHyphen := "AIza" + "Sy0123456789abcdefghijkLMNOPQR1234-"
	tgTokenTrailingHyphen := "123456789:" + "ABCdefGHIjklMNOpqrSTUvwxYZ01234567-"
	tgBotURL := "https://api.telegram.org/bot" + "123456789:" + "ABCdefGHIjklMNOpqrSTUvwxYZ012345678" + "/sendMessage"
	slackHook := "https://hooks.slack.com/" + "services/T12345678/B12345678/" + "abcdefghijklmnopqrstuvwx"
	discordHook := "https://discord.com/api/" + "webhooks/123456789012345678/" + strings.Repeat("aB1-", 15)
	gitlabTok := "glpat-" + "abcdef1234567890ABCD-"
	npmTok := "npm_" + "1234567890abcdefABCDEF1234567890abcd"
	pypiTok := "pypi-" + "AgEIcHlwaS5vcmc" + strings.Repeat("A", 40)
	sendgridKey := "SG." + "abcdefghijklmnopqrstuv" + "." + "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789abcdefg"
	hfTok := "hf_" + "abcdefghijklmnopqrstuvwxyz12345678"

	redactCases := []struct {
		name   string
		input  string
		secret string
	}{
		{"google_key_trailing_hyphen", "k=" + gKeyTrailingHyphen, gKeyTrailingHyphen},
		{"adjacent_google_keys_single_space", gKeyTrailingHyphen + " " + gKeyTrailingHyphen, gKeyTrailingHyphen},
		{"telegram_trailing_hyphen", tgTokenTrailingHyphen, tgTokenTrailingHyphen},
		{"telegram_bot_url", tgBotURL, "ABCdefGHIjklMNOpqrSTUvwxYZ012345678"},
		{"rediss_dsn", "rediss://default:MyProdRedisVal99@prod.upstash.io:6379", "MyProdRedisVal99"},
		{"redis_password_only", "redis://:MyProdRedisVal99@redis.internal:6379", "MyProdRedisVal99"},
		{"amqps_dsn", "amqps://mq:BrokerVal99!@rmq.internal:5671", "BrokerVal99!"},
		{"smtps_dsn", "smtps://mailer:MailVal99!@smtp.internal:465", "MailVal99!"},
		{"sftp_dsn", "sftp://deploy:SftpVal99!@files.internal:22", "SftpVal99!"},
		{"wss_dsn", "wss://client:SocketVal99!@ws.internal/feed", "SocketVal99!"},
		{"basic_auth", "Authorization: Basic " + "dXNlcjpzdXBlcnNlY3JldHBhc3N3b3Jk", "dXNlcjpzdXBlcnNlY3JldHBhc3N3b3Jk"},
		{"slack_webhook", "notify=" + slackHook, slackHook},
		{"discord_webhook", "notify=" + discordHook, discordHook},
		{"gitlab_token", "GITLAB=" + gitlabTok, gitlabTok},
		{"npm_token", "NPM=" + npmTok, npmTok},
		{"pypi_token", "PYPI=" + pypiTok, pypiTok},
		{"sendgrid_key", "MAIL=" + sendgridKey, sendgridKey},
		{"huggingface_token", "HF=" + hfTok, hfTok},
	}

	for _, tc := range redactCases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := Check(tc.input, false); err == nil {
				t.Fatalf("expected strict mode rejection for %s", tc.name)
			}
			res, err := Check(tc.input, true)
			if err != nil {
				t.Fatalf("expected redact mode to succeed for %s: %v", tc.name, err)
			}
			if strings.Contains(res.Text, tc.secret) {
				t.Fatalf("%s leaked secret in %q", tc.name, res.Text)
			}
			if rem := Scan(res.Text); len(rem) != 0 {
				t.Fatalf("%s left residual findings %+v in %q", tc.name, rem, res.Text)
			}
		})
	}
}
