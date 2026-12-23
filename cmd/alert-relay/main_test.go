package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/emersion/go-smtp"
	"github.com/zaynlee-Z/alert-relay/internal/admin"
	arc "github.com/zaynlee-Z/alert-relay/internal/crypto"
	"github.com/zaynlee-Z/alert-relay/internal/model"
	"github.com/zaynlee-Z/alert-relay/internal/store"
)

func writeCfg(t *testing.T, path string, db string) {
	t.Helper()
	os.WriteFile(path, []byte("server:\n  http_listen: 127.0.0.1:0\n  admin_socket: "+filepath.Join(filepath.Dir(path), "admin.sock")+"\nstorage:\n  db_path: "+db+"\n  encryption:\n    enabled: false\nroutes: {}\nsources: []\nchannels: {}\n"), 0600)
}
func TestKeygen(t *testing.T) {
	if err := keygen(); err != nil {
		t.Fatal(err)
	}
}
func TestValidate(t *testing.T) {
	d := t.TempDir()
	cfg := filepath.Join(d, "cfg.yaml")
	writeCfg(t, cfg, filepath.Join(d, "db"))
	if err := validate([]string{"-config", cfg}); err != nil {
		t.Fatal(err)
	}
	bad := filepath.Join(d, "bad.yaml")
	os.WriteFile(bad, []byte("server:\n  http_listen: 1.2.3.4:80\n"), 0600)
	if err := validate([]string{"-config", bad}); err == nil {
		t.Fatal("expected invalid config")
	}
}

func TestValidatePureEnv(t *testing.T) {
	previous := os.Environ()
	os.Clearenv()
	t.Cleanup(func() {
		os.Clearenv()
		for _, item := range previous {
			parts := strings.SplitN(item, "=", 2)
			_ = os.Setenv(parts[0], parts[1])
		}
	})
	key, err := arc.Keygen()
	if err != nil {
		t.Fatal(err)
	}
	for name, value := range map[string]string{
		"ALERT_RELAY_MASTER_KEY": key,
		"SOURCE_API_TOKEN":       "token",
		"WEBHOOK_URL":            "https://hook.example.test/notify",
	} {
		if err := os.Setenv(name, value); err != nil {
			t.Fatal(err)
		}
	}
	if err := validate(nil); err != nil {
		t.Fatal(err)
	}
}

func TestHealthcheckDerivesHTTPURL(t *testing.T) {
	server := http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/healthz" {
			t.Errorf("unexpected healthcheck path %q", r.URL.Path)
		}
		w.WriteHeader(http.StatusOK)
	})}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Skipf("TCP listeners unavailable: %v", err)
	}
	go server.Serve(listener)
	t.Cleanup(func() {
		server.Close()
	})
	previous := os.Environ()
	os.Clearenv()
	t.Cleanup(func() {
		os.Clearenv()
		for _, item := range previous {
			parts := strings.SplitN(item, "=", 2)
			_ = os.Setenv(parts[0], parts[1])
		}
	})
	if err := os.Setenv("ALERT_RELAY_HTTP_LISTEN", listener.Addr().String()); err != nil {
		t.Fatal(err)
	}
	if err := healthcheck(nil); err != nil {
		t.Fatal(err)
	}
}

func TestDefaultHealthcheckURLUsesYAMLServerSettings(t *testing.T) {
	d := t.TempDir()
	path := filepath.Join(d, "config.yaml")
	if err := os.WriteFile(path, []byte("server:\n  http_listen: 0.0.0.0:9443\n  tls:\n    enabled: true\n"), 0600); err != nil {
		t.Fatal(err)
	}
	previous := os.Environ()
	os.Clearenv()
	t.Cleanup(func() {
		os.Clearenv()
		for _, item := range previous {
			parts := strings.SplitN(item, "=", 2)
			_ = os.Setenv(parts[0], parts[1])
		}
	})
	got, tlsEnabled, err := defaultHealthcheckURL(path)
	if err != nil {
		t.Fatal(err)
	}
	if got != "https://127.0.0.1:9443/healthz" || !tlsEnabled {
		t.Fatalf("healthcheck URL=%q tls=%v", got, tlsEnabled)
	}
}

func TestHealthcheckDerivesHTTPSURL(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	certTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:    time.Now().Add(-time.Minute),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, certTemplate, certTemplate, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert := tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  key,
	}
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Skipf("TCP listeners unavailable: %v", err)
	}
	tlsListener := tls.NewListener(listener, &tls.Config{Certificates: []tls.Certificate{cert}})
	server := http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/healthz" {
			t.Errorf("unexpected healthcheck path %q", r.URL.Path)
		}
		w.WriteHeader(http.StatusOK)
	})}
	go server.Serve(tlsListener)
	t.Cleanup(func() { server.Close() })
	previous := os.Environ()
	os.Clearenv()
	t.Cleanup(func() {
		os.Clearenv()
		for _, item := range previous {
			parts := strings.SplitN(item, "=", 2)
			_ = os.Setenv(parts[0], parts[1])
		}
	})
	if err := os.Setenv("ALERT_RELAY_TLS_ENABLED", "true"); err != nil {
		t.Fatal(err)
	}
	if err := os.Setenv("ALERT_RELAY_HTTP_LISTEN", listener.Addr().String()); err != nil {
		t.Fatal(err)
	}
	if err := healthcheck(nil); err != nil {
		t.Fatal(err)
	}
}

func TestRekey(t *testing.T) {
	d := t.TempDir()
	db := filepath.Join(d, "db.sqlite")
	k1, _ := arc.Keygen()
	k2, _ := arc.Keygen()
	os.Setenv("K1", k1)
	os.Setenv("K2", k2)
	defer os.Unsetenv("K1")
	defer os.Unsetenv("K2")
	cfgPath := filepath.Join(d, "cfg.yaml")
	yaml := `server:\n  http_listen: 127.0.0.1:0\nstorage:\n  db_path: ` + db + `\n  encryption:\n    enabled: true\n    active_key_id: k1\n    keys:\n      k1:\n        env: K1\n      k2:\n        env: K2\nroutes: {}\nsources: []\nchannels: {}\n`
	os.WriteFile(cfgPath, []byte(strings.ReplaceAll(yaml, "\\n", "\n")), 0600)
	cfg, err := load(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(db, cfg.Keyring, int64(1<<20))
	if err != nil {
		t.Fatal(err)
	}
	_, err = st.Enqueue(context.Background(), store.EnqueueInput{EventID: model.NewEventID(), Source: "s", Route: "r", Severity: model.SeverityInfo, Fingerprint: []byte("fp"), Payload: model.Payload{Body: "secret"}, Channels: []string{"c"}})
	if err != nil {
		t.Fatal(err)
	}
	st.Close()
	// rotate active key by editing config
	yaml2 := strings.ReplaceAll(yaml, "active_key_id: k1", "active_key_id: k2")
	os.WriteFile(cfgPath, []byte(strings.ReplaceAll(yaml2, "\\n", "\n")), 0600)
	if err := rekey([]string{"-config", cfgPath}); err != nil {
		t.Fatal(err)
	}
	yaml3 := strings.ReplaceAll(yaml2, "      k1:\n        env: K1\n", "")
	os.WriteFile(cfgPath, []byte(strings.ReplaceAll(yaml3, "\\n", "\n")), 0600)
	cfg2, err := load(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	st2, err := store.Open(db, cfg2.Keyring, int64(1<<20))
	if err != nil {
		t.Fatal(err)
	}
	defer st2.Close()
	if _, err := st2.GetEventMeta(context.Background(), ""); err == nil {
		t.Fatal("unexpected empty event id lookup success")
	}
	rows, err := st2.RawDB().Query("SELECT event_id FROM events LIMIT 1")
	if err != nil {
		t.Fatal(err)
	}
	if !rows.Next() {
		rows.Close()
		t.Fatal("missing rekeyed event")
	}
	var eventID string
	if err := rows.Scan(&eventID); err != nil {
		rows.Close()
		t.Fatal(err)
	}
	rows.Close()
	ev, _, err := st2.GetEventWithDeliveries(context.Background(), eventID, true)
	if err != nil || ev.Payload.Body != "secret" {
		t.Fatalf("k2-only decrypt failed: err=%v body=%q", err, ev.Payload.Body)
	}
}

func TestEndToEndDaemon(t *testing.T) {
	d := t.TempDir()
	httpProbe, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		if strings.Contains(strings.ToLower(err.Error()), "operation not permitted") {
			t.Skip("sandbox forbids TCP listeners")
		}
		t.Fatal(err)
	}
	httpAddr := httpProbe.Addr().String()
	_ = httpProbe.Close()
	smtpProbe, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		if strings.Contains(strings.ToLower(err.Error()), "operation not permitted") {
			t.Skip("sandbox forbids TCP listeners")
		}
		t.Fatal(err)
	}
	smtpAddr := smtpProbe.Addr().String()
	_ = smtpProbe.Close()

	key, err := arc.Keygen()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Setenv("E2E_MASTER_KEY", key); err != nil {
		t.Fatal(err)
	}
	defer os.Unsetenv("E2E_MASTER_KEY")
	db := filepath.Join(d, "relay.db")
	sock := filepath.Join(d, "admin.sock")
	cfgPath := filepath.Join(d, "config.yaml")
	cfg := fmt.Sprintf(`server:
  http_listen: %s
  admin_socket: %s
  smtp:
    enabled: true
    listen: %s
    domain: example.test
    require_auth: false
    allow_no_auth_cidrs: ["127.0.0.0/8"]
storage:
  db_path: %s
  encryption:
    enabled: true
    active_key_id: k1
    keys:
      k1:
        env: E2E_MASTER_KEY
sources:
  - name: http
    token_env: E2E_TOKEN
    allowed_routes: [default]
    default_route: default
  - name: smtp-local
    allowed_routes: [default]
routes:
  default:
    rules:
      - channels: [sink]
channels:
  sink:
    type: webhook
    url: https://example.invalid/notify
`, httpAddr, sock, smtpAddr, db)
	if err := os.Setenv("E2E_TOKEN", "e2e-token"); err != nil {
		t.Fatal(err)
	}
	defer os.Unsetenv("E2E_TOKEN")
	if err := os.WriteFile(cfgPath, []byte(cfg), 0600); err != nil {
		t.Fatal(err)
	}

	serveErr := make(chan error, 1)
	go func() { serveErr <- serve([]string{"-config", cfgPath}) }()
	client := &http.Client{Timeout: 2 * time.Second}
	var resp *http.Response
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); {
		resp, err = client.Get("http://" + httpAddr + "/healthz")
		if err == nil {
			_ = resp.Body.Close()
			break
		}
		select {
		case err := <-serveErr:
			t.Fatalf("serve exited early: %v", err)
		default:
		}
		time.Sleep(25 * time.Millisecond)
	}
	if err != nil {
		t.Fatal(err)
	}
	shutdown := func() {
		client.CloseIdleConnections()
		_ = syscall.Kill(os.Getpid(), syscall.SIGTERM)
		select {
		case err := <-serveErr:
			if err != nil {
				t.Errorf("serve: %v", err)
			}
		case <-time.After(10 * time.Second):
			t.Error("daemon did not shut down")
		}
	}
	defer shutdown()

	req, _ := http.NewRequest(http.MethodPost, "http://"+httpAddr+"/v1/notify", strings.NewReader(`{"title":"http alert","body":"e2e body","severity":"warning"}`))
	req.Header.Set("Authorization", "Bearer e2e-token")
	req.Header.Set("Content-Type", "application/json")
	resp, err = client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusAccepted {
		b, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		t.Fatalf("notify status %d: %s", resp.StatusCode, b)
	}
	_ = resp.Body.Close()

	smtpClient, err := smtp.Dial(smtpAddr)
	if err != nil {
		t.Fatal(err)
	}
	if err = smtpClient.Mail("sender@example.test", nil); err != nil {
		t.Fatal(err)
	}
	if err = smtpClient.Rcpt("default@example.test", nil); err != nil {
		t.Fatal(err)
	}
	w, err := smtpClient.Data()
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.WriteString(w, "From: sender@example.test\r\nTo: default@example.test\r\nSubject: smtp alert\r\nContent-Type: text/plain\r\n\r\ne2e smtp body\r\n")
	if err = w.Close(); err != nil {
		t.Fatal(err)
	}
	_ = smtpClient.Quit()

	if _, status, err := admin.NewUnixClient(sock).Request(context.Background(), http.MethodGet, "/admin/v1/status", nil); err != nil || status != http.StatusOK {
		t.Fatalf("admin status failed: status=%d err=%v", status, err)
	}
	if err := ctl([]string{"-socket", sock, "status"}); err != nil {
		t.Fatal(err)
	}
	if err := ctl([]string{"-socket", sock, "queue", "list"}); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Kill(os.Getpid(), syscall.SIGHUP); err != nil {
		t.Fatal(err)
	}
	time.Sleep(100 * time.Millisecond)

	raw, err := os.ReadFile(db)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(raw, []byte("e2e body")) || bytes.Contains(raw, []byte("e2e smtp body")) {
		t.Fatal("plaintext payload leaked into database")
	}
}
