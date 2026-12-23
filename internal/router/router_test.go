package router

import (
	"net/url"
	"testing"

	"github.com/zaynlee-Z/alert-relay/internal/config"
	"github.com/zaynlee-Z/alert-relay/internal/model"
)

func TestResolveAndNormalize(t *testing.T) {
	cfg := &config.RuntimeConfig{Config: config.Config{Routes: map[string]config.RouteConfig{"alerts": {Rules: []config.RouteRule{{Channels: []string{"a", "b"}}, {Severities: []string{"critical"}, Channels: []string{"b", "c"}}}}}}}
	got, err := Resolve(cfg, "alerts", model.SeverityCritical)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 3 || got[0] != "a" || got[1] != "b" || got[2] != "c" {
		t.Fatalf("channels = %#v", got)
	}
	p, key, err := NormalizeGenericJSON([]byte(`{"alerts":[{"annotations":{"summary":"Disk full"}}],"message":"details","level":"critical","host":"node-1","tags":"prod,db","dedup_key":"id-1"}`), config.FieldMap{Title: "alerts.0.annotations.summary"})
	if err != nil || p.Title != "Disk full" || p.Body != "details" || p.Severity != model.SeverityCritical || key != "id-1" || len(p.Tags) != 2 {
		t.Fatalf("payload=%+v key=%q err=%v", p, key, err)
	}
	f, key, err := NormalizeForm(url.Values{"title": {"hello"}, "body": {"world"}, "severity": {"warn"}, "tags": {"a,b"}, "dedup_key": {"k"}})
	if err != nil || f.Title != "hello" || key != "k" {
		t.Fatalf("form=%+v key=%q err=%v", f, key, err)
	}
	plain, err := NormalizePlainText([]byte("text"), "subject")
	if err != nil || plain.Title != "subject" || plain.Body != "text" {
		t.Fatalf("plain=%+v err=%v", plain, err)
	}
}

func TestNormalizeSourceHostAndSeverityInference(t *testing.T) {
	p, _, err := NormalizeGenericJSON([]byte(`{"title":"节点离线：us-west-01","source":"komari","host":"us-west-01"}`), config.FieldMap{})
	if err != nil {
		t.Fatal(err)
	}
	if p.Source != "komari" || p.Host != "us-west-01" || p.Severity != model.SeverityCritical {
		t.Fatalf("payload=%+v", p)
	}
	p, _, err = NormalizeGenericJSON([]byte(`{"title":"节点离线：us-west-01","source":"komari","host":"us-west-01","severity":"info"}`), config.FieldMap{})
	if err != nil {
		t.Fatal(err)
	}
	if p.Severity != model.SeverityInfo {
		t.Fatalf("explicit severity=%q", p.Severity)
	}
	f, _, err := NormalizeForm(url.Values{"title": {"节点离线：us-west-01"}, "source": {"komari"}, "host": {"us-west-01"}})
	if err != nil {
		t.Fatal(err)
	}
	if f.Source != "komari" || f.Host != "us-west-01" || f.Severity != model.SeverityCritical {
		t.Fatalf("form payload=%+v", f)
	}
	plain, err := NormalizePlainText([]byte("details"), "节点离线：us-west-01")
	if err != nil || plain.Severity != model.SeverityCritical {
		t.Fatalf("plain payload=%+v err=%v", plain, err)
	}
}
