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
