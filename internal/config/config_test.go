package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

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
