package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	arc "github.com/zaynlee-Z/alert-relay/internal/crypto"
)

func envOnly(t *testing.T, values map[string]string) {
	t.Helper()
	previous := os.Environ()
	os.Clearenv()
	for key, value := range values {
		if err := os.Setenv(key, value); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() {
		os.Clearenv()
		for _, item := range previous {
			parts := strings.SplitN(item, "=", 2)
			_ = os.Setenv(parts[0], parts[1])
		}
	})
}

func validYAML(keyEnv string) string {
	return "server:\n" +
		"  http_listen: 127.0.0.1:8080\n" +
		"storage:\n  encryption:\n    enabled: true\n    active_key_id: k1\n    key_env: " + keyEnv + "\n" +
		"sources:\n  - name: src\n    token_env: SRC_TOKEN\n    allowed_routes: [r1]\n" +
		"channels:\n  ch:\n    type: webhook\n    url: https://example.test/hook\n" +
		"routes:\n  r1:\n    rules:\n      - severities: [warning]\n        channels: [ch]\n"
}

func TestLoadDefaultsAndRedaction(t *testing.T) {
	os.Setenv("MASTER_KEY", strings.Repeat("a", 64))
	os.Setenv("SRC_TOKEN", "top-secret")
	defer os.Clearenv()
	r, err := LoadYAML([]byte(validYAML("MASTER_KEY")))
	if err != nil {
		t.Fatal(err)
	}
	if r.Server.MaxBodyBytes != 32768 || r.Storage.EventTTL.Hours() != 24 {
		t.Fatalf("defaults not applied: %+v", r.Server)
	}
	if !r.Sources[0].HasTokenHash {
		t.Fatal("token hash not compiled")
	}
	b, _ := r.RedactedJSON()
	if strings.Contains(string(b), "top-secret") {
		t.Fatal("secret leaked")
	}
	if r.Render.Locale != "zh" || r.Render.Theme != "apple" || r.Render.Style != "open" || r.Render.Align != "smart" || r.Render.Logo != "auto" {
		t.Fatalf("render defaults not applied: %+v", r.Render)
	}
}

func TestRenderConfigYAMLAndValidation(t *testing.T) {
	os.Setenv("MASTER_KEY", strings.Repeat("a", 64))
	os.Setenv("SRC_TOKEN", "x")
	defer os.Clearenv()
	y := validYAML("MASTER_KEY") + "render:\n  locale: EN\n  theme: slate\n  style: CARD\n  align: LEFT\n  logo: OFF\n"
	r, err := LoadYAML([]byte(y))
	if err != nil {
		t.Fatal(err)
	}
	if r.Render.Locale != "en" || r.Render.Theme != "slate" || r.Render.Style != "card" || r.Render.Align != "left" || r.Render.Logo != "off" {
		t.Fatalf("render yaml=%+v", r.Render)
	}
	bad := validYAML("MASTER_KEY") + "render:\n  theme: neon\n"
	if _, err := LoadYAML([]byte(bad)); err == nil || !strings.Contains(err.Error(), "render.theme") {
		t.Fatalf("invalid render config accepted: %v", err)
	}
	bad = validYAML("MASTER_KEY") + "render:\n  style: stacked\n"
	if _, err := LoadYAML([]byte(bad)); err == nil || !strings.Contains(err.Error(), "render.style") {
		t.Fatalf("invalid render style accepted: %v", err)
	}
}

func TestRenderThemePaletteNamesValidate(t *testing.T) {
	os.Setenv("MASTER_KEY", strings.Repeat("a", 64))
	os.Setenv("SRC_TOKEN", "x")
	defer os.Clearenv()
	for _, theme := range []string{"clean", "linear", "apple", "github", "morandi", "ops", "slate", "minimal"} {
		y := validYAML("MASTER_KEY") + "render:\n  theme: " + theme + "\n"
		if _, err := LoadYAML([]byte(y)); err != nil {
			t.Fatalf("theme %q rejected: %v", theme, err)
		}
	}
}

func TestValidationFailures(t *testing.T) {
	os.Setenv("MASTER_KEY", strings.Repeat("a", 64))
	os.Setenv("SRC_TOKEN", "x")
	defer os.Clearenv()
	y := strings.Replace(validYAML("MASTER_KEY"), `127.0.0.1:8080`, `8.8.8.8:8080`, 1)
	if _, err := LoadYAML([]byte(y)); err == nil {
		t.Fatal("public HTTP listener accepted without TLS")
	}
	y = strings.Replace(validYAML("MASTER_KEY"), `https://example.test/hook`, `http://example.test/hook`, 1)
	if _, err := LoadYAML([]byte(y)); err == nil {
		t.Fatal("insecure outbound URL accepted")
	}
	tg := strings.Replace(validYAML("MASTER_KEY"), "type: webhook", "type: telegram\n    api_base: http://telegram.example", 1)
	if _, err := LoadYAML([]byte(tg)); err == nil {
		t.Fatal("insecure telegram api_base accepted")
	}
}

func TestSMTPYAMLPortMayBeOmittedButInvalidValuesFail(t *testing.T) {
	os.Setenv("MASTER_KEY", strings.Repeat("a", 64))
	os.Setenv("SRC_TOKEN", "x")
	defer os.Clearenv()
	y := strings.Replace(validYAML("MASTER_KEY"), "type: webhook", "type: smtp\n    host: smtp.example.test\n    allow_insecure_plaintext: true", 1)
	if _, err := LoadYAML([]byte(y)); err != nil {
		t.Fatalf("omitted SMTP port rejected: %v", err)
	}
	for _, port := range []string{"-1", "70000"} {
		bad := strings.Replace(y, "allow_insecure_plaintext: true", "port: "+port+"\n    allow_insecure_plaintext: true", 1)
		if _, err := LoadYAML([]byte(bad)); err == nil {
			t.Fatalf("invalid SMTP port %s accepted", port)
		}
	}
}

func TestSecretFileAndReloadRollback(t *testing.T) {
	d := t.TempDir()
	f := filepath.Join(d, "key")
	if err := os.WriteFile(f, []byte(strings.Repeat("b", 64)+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	os.Setenv("SRC_TOKEN", "x")
	defer os.Clearenv()
	y := strings.Replace(validYAML("MASTER_KEY"), "key_env: MASTER_KEY", "key_file: "+f, 1)
	m := NewManager(nil)
	if err := m.Reload([]byte(y)); err != nil {
		t.Fatal(err)
	}
	old := m.Snapshot()
	if err := m.Reload([]byte("storage: {encryption: {enabled: true}}")); err == nil {
		t.Fatal("invalid reload accepted")
	}
	if m.Snapshot() != old {
		t.Fatal("failed reload changed snapshot")
	}
}

func TestLoadFromEnvSMTPOnly(t *testing.T) {
	previousInContainer := inContainer
	inContainer = func() bool { return true }
	t.Cleanup(func() { inContainer = previousInContainer })
	key, err := arc.Keygen()
	if err != nil {
		t.Fatal(err)
	}
	envOnly(t, map[string]string{
		"ALERT_RELAY_MASTER_KEY":   key,
		"SOURCE_API_TOKEN":         "api-token",
		"SMTP_HOST":                "smtp.example.test",
		"SMTP_USERNAME":            "relay@example.test",
		"SMTP_PASSWORD":            "outbound-password",
		"SMTP_FROM":                "relay@example.test",
		"SMTP_TO":                  "ops@example.test",
		"SMTP_IN_PASSWORD":         "inbound-password",
		"ALERT_RELAY_LOCALE":       "en",
		"ALERT_RELAY_THEME":        "minimal",
		"ALERT_RELAY_RENDER_STYLE": "card",
		"ALERT_RELAY_RENDER_ALIGN": "center",
		"ALERT_RELAY_RENDER_LOGO":  "off",
	})
	cfg, err := LoadFromEnv()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Render.Locale != "en" || cfg.Render.Theme != "minimal" || cfg.Render.Style != "card" || cfg.Render.Align != "center" || cfg.Render.Logo != "off" {
		t.Fatalf("render env overrides=%+v", cfg.Render)
	}
	if !cfg.Server.SMTP.Enabled || cfg.Server.SMTP.Listen != "0.0.0.0:2525" {
		t.Fatalf("unexpected SMTP ingress config: %+v", cfg.Server.SMTP)
	}
	if cfg.Sources[0].SMTPUsername != "relay" || cfg.Sources[0].SMTPPassword != "inbound-password" {
		t.Fatalf("unexpected SMTP source credentials: %+v", cfg.Sources[0])
	}
	if cfg.Channels["smtp"].TLSMode != "ssl" || cfg.Channels["smtp"].Port != 465 {
		t.Fatalf("unexpected SMTP channel: %+v", cfg.Channels["smtp"])
	}
	if cfg.Channels["smtp"].From != "relay@example.test" || len(cfg.Channels["smtp"].To) != 1 {
		t.Fatalf("SMTP addresses were not resolved: %+v", cfg.Channels["smtp"])
	}
}

func TestLoadFromEnvSecretFiles(t *testing.T) {
	d := t.TempDir()
	files := map[string]string{
		"smtp-in":   "inbound-file-password\n",
		"smtp-user": "relay-file@example.test\n",
		"smtp-pass": "outbound-file-password\n",
		"bark-url":  "https://bark.example.test/file-device\n",
	}
	paths := make(map[string]string, len(files))
	for name, value := range files {
		path := filepath.Join(d, name)
		if err := os.WriteFile(path, []byte(value), 0600); err != nil {
			t.Fatal(err)
		}
		paths[name] = path
	}
	key, err := arc.Keygen()
	if err != nil {
		t.Fatal(err)
	}
	envOnly(t, map[string]string{
		"ALERT_RELAY_MASTER_KEY": key,
		"SMTP_IN_PASSWORD_FILE":  paths["smtp-in"],
		"SMTP_HOST":              "smtp.example.test",
		"SMTP_USERNAME_FILE":     paths["smtp-user"],
		"SMTP_PASSWORD_FILE":     paths["smtp-pass"],
		"BARK_URL_FILE":          paths["bark-url"],
	})
	cfg, err := LoadFromEnv()
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.Server.SMTP.Enabled || cfg.Sources[0].SMTPPasswordFile != paths["smtp-in"] || cfg.Sources[0].SMTPPassword != "inbound-file-password" {
		t.Fatalf("SMTP ingress file secret was not configured: %+v", cfg.Sources[0])
	}
	smtp := cfg.Channels["smtp"]
	if smtp.UsernameFile != paths["smtp-user"] || smtp.PasswordFile != paths["smtp-pass"] || smtp.Username != "relay-file@example.test" || smtp.Password != "outbound-file-password" {
		t.Fatalf("SMTP outbound file secrets were not resolved: %+v", smtp)
	}
	bark := cfg.Channels["bark"]
	if bark.URL != "" || bark.URLEnv != "BARK_URL" || bark.URLFile != paths["bark-url"] || bark.ResolvedURL != "https://bark.example.test/file-device" {
		t.Fatalf("Bark URL file was not configured: %+v", bark)
	}
}

func TestLoadFromEnvRejectsPreviousActiveKeyID(t *testing.T) {
	key, err := arc.Keygen()
	if err != nil {
		t.Fatal(err)
	}
	envOnly(t, map[string]string{
		"ALERT_RELAY_MASTER_KEY":    key,
		"ALERT_RELAY_ACTIVE_KEY_ID": "k1",
		"ALERT_RELAY_PREV_KEY_ID":   "k1",
		"SOURCE_API_TOKEN":          "token",
		"WEBHOOK_URL":               "https://hook.example.test/notify",
	})
	if _, err := LoadFromEnv(); err == nil || !strings.Contains(err.Error(), "PREV_KEY_ID") {
		t.Fatalf("expected active/previous key ID rejection, got %v", err)
	}
}

func TestLoadFromEnvBareMetalListenDefaultsAndWildcardGuard(t *testing.T) {
	previousInContainer := inContainer
	inContainer = func() bool { return false }
	t.Cleanup(func() { inContainer = previousInContainer })
	key, err := arc.Keygen()
	if err != nil {
		t.Fatal(err)
	}
	envOnly(t, map[string]string{
		"ALERT_RELAY_MASTER_KEY": key,
		"SOURCE_API_TOKEN":       "token",
		"WEBHOOK_URL":            "https://hook.example.test/notify",
	})
	cfg, err := LoadFromEnv()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Server.HTTPListen != "127.0.0.1:8080" || cfg.Server.SMTP.Listen != "127.0.0.1:2525" || cfg.Server.AllowInsecureWildcard {
		t.Fatalf("unexpected bare-metal defaults: %+v", cfg.Server)
	}
	if err := os.Setenv("ALERT_RELAY_HTTP_LISTEN", "0.0.0.0:8080"); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadFromEnv(); err == nil || !strings.Contains(err.Error(), "wildcard") {
		t.Fatalf("expected HTTP wildcard guard, got %v", err)
	}
	if err := os.Unsetenv("ALERT_RELAY_HTTP_LISTEN"); err != nil {
		t.Fatal(err)
	}
	if err := os.Setenv("SMTP_IN_PASSWORD", "inbound"); err != nil {
		t.Fatal(err)
	}
	if err := os.Setenv("ALERT_RELAY_SMTP_LISTEN", "0.0.0.0:2525"); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadFromEnv(); err == nil || !strings.Contains(err.Error(), "wildcard") {
		t.Fatalf("expected SMTP wildcard guard, got %v", err)
	}
}

func TestLoadFromEnvMultiChannelAndRotation(t *testing.T) {
	key, err := arc.Keygen()
	if err != nil {
		t.Fatal(err)
	}
	previousKey, err := arc.Keygen()
	if err != nil {
		t.Fatal(err)
	}
	envOnly(t, map[string]string{
		"ALERT_RELAY_MASTER_KEY":        key,
		"ALERT_RELAY_PREV_KEY_ID":       "k0",
		"ALERT_RELAY_PREV_MASTER_KEY":   previousKey,
		"SOURCE_API_TOKEN":              "api-token",
		"SMTP_HOST":                     "smtp.example.test",
		"SMTP_PORT":                     "587",
		"TELEGRAM_BOT_TOKEN":            "bot",
		"TELEGRAM_CHAT_ID":              "123",
		"BARK_URL":                      "https://bark.example.test/push",
		"ALERT_RELAY_DEFAULT_CHANNELS":  "bark,smtp",
		"ALERT_RELAY_CRITICAL_CHANNELS": "telegram",
	})
	cfg, err := LoadFromEnv()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Channels["smtp"].TLSMode != "starttls" {
		t.Fatalf("expected STARTTLS for port 587, got %q", cfg.Channels["smtp"].TLSMode)
	}
	if cfg.Keyring == nil || cfg.Keyring.ActiveKeyID() != "k1" {
		t.Fatalf("expected active and previous keys in keyring")
	}
	rules := cfg.Routes["default"].Rules
	if len(rules) != 2 || strings.Join(rules[0].Channels, ",") != "bark,smtp" || strings.Join(rules[1].Channels, ",") != "telegram" {
		t.Fatalf("unexpected routing rules: %+v", rules)
	}
}

func TestLoadFromEnvErrors(t *testing.T) {
	key, err := arc.Keygen()
	if err != nil {
		t.Fatal(err)
	}
	envOnly(t, map[string]string{"ALERT_RELAY_MASTER_KEY": key, "SOURCE_API_TOKEN": "token"})
	if _, err := LoadFromEnv(); err == nil || !strings.Contains(err.Error(), "outbound channel") {
		t.Fatalf("expected missing channel error, got %v", err)
	}
	envOnly(t, map[string]string{"ALERT_RELAY_MASTER_KEY": key, "WEBHOOK_URL": "https://hook.example.test"})
	if _, err := LoadFromEnv(); err == nil || !strings.Contains(err.Error(), "ingress credential") {
		t.Fatalf("expected missing ingress credential error, got %v", err)
	}
}

func TestYAMLChannelEnvironmentReferences(t *testing.T) {
	envOnly(t, map[string]string{
		"SRC_TOKEN": "token",
		"SMTP_HOST": "smtp.example.test",
		"SMTP_PORT": "2525",
		"SMTP_TLS":  "starttls",
		"SMTP_FROM": "from@example.test",
		"SMTP_TO":   "one@example.test, two@example.test",
	})
	yamlData := `server:
  http_listen: 127.0.0.1:8080
storage:
  encryption:
    enabled: false
sources:
  - name: src
    token_env: SRC_TOKEN
    allowed_routes: [default]
routes:
  default:
    rules:
      - channels: [smtp]
channels:
  smtp:
    type: smtp
    host_env: SMTP_HOST
    port_env: SMTP_PORT
    tls_mode_env: SMTP_TLS
    from_env: SMTP_FROM
    to_env: SMTP_TO
    allow_insecure_plaintext: true
`
	cfg, err := LoadYAML([]byte(yamlData))
	if err != nil {
		t.Fatal(err)
	}
	ch := cfg.Channels["smtp"]
	if ch.Host != "smtp.example.test" || ch.Port != 2525 || ch.TLSMode != "starttls" || ch.From != "from@example.test" || strings.Join(ch.To, ",") != "one@example.test,two@example.test" {
		t.Fatalf("environment references were not resolved: %+v", ch)
	}
}
