package admin

import (
	"bytes"
	"context"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/zaynlee-Z/alert-relay/internal/config"
	"github.com/zaynlee-Z/alert-relay/internal/model"
	"github.com/zaynlee-Z/alert-relay/internal/store"
)

func testAdmin(t *testing.T) (*Server, *store.Store, string) {
	t.Helper()
	dir := t.TempDir()
	st, err := store.Open(filepath.Join(dir, "db.sqlite"), int64(1<<20))
	if err != nil {
		t.Fatal(err)
	}
	cfg := &config.RuntimeConfig{}
	cfg.Storage.SucceededRetention = time.Hour
	cfg.Storage.DeadRetention = time.Hour
	cfg.Server.AdminSocket = filepath.Join(dir, "admin.sock")
	cfg.Channels = map[string]config.ChannelConfig{"x": {Type: "webhook", URL: "http://example.com"}}
	srv := NewServer(cfg, st, nil)
	return srv, st, dir
}
func enqueueEvent(t *testing.T, st *store.Store) string {
	t.Helper()
	id := model.NewEventID()
	_, err := st.Enqueue(context.Background(), store.EnqueueInput{EventID: id, Source: "src", Route: "r", Severity: model.SeverityWarning, Fingerprint: []byte("fp"), Payload: model.Payload{Title: "title", Body: "secret body", Severity: model.SeverityWarning}, Channels: []string{"x"}})
	if err != nil {
		t.Fatal(err)
	}
	return id
}
func req(s *Server, method, path string, body []byte) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, path, bytes.NewReader(body))
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, r)
	return w
}
func TestAdminHandlers(t *testing.T) {
	s, st, _ := testAdmin(t)
	defer st.Close()
	eid := enqueueEvent(t, st)
	w := req(s, "GET", "/admin/v1/status", nil)
	if w.Code != 200 {
		t.Fatalf("status %d", w.Code)
	}
	if bytes.Contains(w.Body.Bytes(), []byte("secret")) {
		t.Fatal("secret leaked")
	}
	w = req(s, "GET", "/admin/v1/queue?channel=x&state=pending", nil)
	if w.Code != 200 {
		t.Fatal(w.Code)
	}
	w = req(s, "GET", "/admin/v1/events/"+eid, nil)
	if w.Code != 200 || bytes.Contains(w.Body.Bytes(), []byte("secret body")) {
		t.Fatalf("event body leak %d %s", w.Code, w.Body.String())
	}
	w = req(s, "GET", "/admin/v1/events/"+eid+"?include_body=true", nil)
	if w.Code != 200 || !bytes.Contains(w.Body.Bytes(), []byte("secret body")) {
		t.Fatalf("include body failed %d", w.Code)
	}
	var ds []model.Delivery
	ds, _ = st.ListDeliveries(context.Background(), store.DeliveryFilter{})
	if len(ds) == 0 {
		t.Fatal("no delivery")
	}
	w = req(s, "POST", "/admin/v1/events/"+eid+"/replay", []byte(`{"channels":["x"]}`))
	if w.Code != 200 {
		t.Fatalf("replay %d %s", w.Code, w.Body.String())
	}
	w = req(s, "POST", "/admin/v1/queue/purge", nil)
	if w.Code != 200 {
		t.Fatal(w.Code)
	}
	w = req(s, "POST", "/admin/v1/test", []byte(`{"channel":"missing"}`))
	if w.Code == 500 {
		t.Log("expected worker unavailable or channel error")
	}
}

func TestAdminTestParameters(t *testing.T) {
	testReq := testRequest{Severity: "critical", Host: "us-west-01", Source: "komari", ActionURL: "https://status.example.com", ActionLabel: "Status", Title: "test", Body: "test"}
	sev, err := model.ParseSeverity(testReq.Severity)
	if err != nil {
		t.Fatal(err)
	}
	ev := buildTestEvent(testReq, sev)
	if ev.Severity != model.SeverityCritical || ev.Payload.Severity != model.SeverityCritical || ev.Payload.Host != "us-west-01" || ev.Payload.Source != "komari" || ev.Payload.ActionURL != "https://status.example.com" || ev.Payload.ActionLabel != "Status" {
		t.Fatalf("event=%+v", ev)
	}
	s, st, _ := testAdmin(t)
	defer st.Close()
	w := req(s, "POST", "/admin/v1/test", []byte(`{"channel":"missing","severity":"critical","host":"us-west-01","source":"komari","action_url":"https://status.example.com","action_label":"Status"}`))
	if w.Code != 200 {
		t.Fatalf("test endpoint %d %s", w.Code, w.Body.String())
	}
}
func TestAdminRetry(t *testing.T) {
	s, st, _ := testAdmin(t)
	defer st.Close()
	enqueueEvent(t, st)
	st.RawDB().Exec("UPDATE deliveries SET state='dead'")
	ds, _ := st.ListDeliveries(context.Background(), store.DeliveryFilter{})
	path := "/admin/v1/queue/" + fmtInt(ds[0].DeliveryID) + "/retry"
	w := req(s, "POST", path, nil)
	if w.Code != 200 {
		t.Fatalf("retry %d %s", w.Code, w.Body.String())
	}
}
func fmtInt(i int64) string { return strconv.FormatInt(i, 10) }
func TestPrepareSocketSymlink(t *testing.T) {
	d := t.TempDir()
	target := filepath.Join(d, "target")
	os.WriteFile(target, []byte("x"), 0600)
	link := filepath.Join(d, "sock")
	os.Symlink(target, link)
	if err := prepareSocket(link); err == nil {
		t.Fatal("expected symlink refusal")
	}
}
