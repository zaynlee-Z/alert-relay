package render

import (
	"fmt"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/zaynlee-Z/alert-relay/internal/model"
	h "golang.org/x/net/html"
)

func testEvent() model.Event {
	return model.Event{EventID: "evt-1", Source: "vpskit", Route: "alerts", Severity: model.SeverityCritical, ReceivedAt: time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC), Payload: model.Payload{Title: "Disk <full>", Host: "hk-01", Body: "[critical] Disk: 95%\nsource 192.0.2.1 service ssh.service\nMessage: <unsafe>", Tags: []string{"prod"}, ActionURL: "https://example.com/details"}}
}

func TestBuiltInEmailEscapesAndRendersFacts(t *testing.T) {
	subject, plain, body := RenderEmail(testEvent())
	if !strings.Contains(subject, "严重 · ") || strings.Contains(body, "<full>") || !strings.Contains(body, "192.0.2.1") || !strings.Contains(body, "#") {
		t.Fatalf("unexpected rendered email subject=%q body=%q", subject, body)
	}
	if !strings.Contains(plain, "Host: hk-01") || !strings.Contains(body, "#E11D48") || strings.Contains(body, "View Details") {
		t.Fatalf("missing email content plain=%q", plain)
	}
}

func TestEmailFooterDoesNotDuplicatePillsInHTMLMeta(t *testing.T) {
	e := testEvent()
	e.Payload.Source = "komari"
	e.Payload.Tags = []string{"offline", "prod"}
	_, _, body := RenderEmail(e)
	if got := strings.Count(body, `class="ar-pill"`); got != 3 {
		t.Fatalf("pill spans=%d", got)
	}
	for _, pill := range []string{"komari", "offline", "prod"} {
		if got := strings.Count(body, ">"+pill+"</span>"); got != 1 {
			t.Fatalf("%s occurrences=%d", pill, got)
		}
	}
}

func TestPayloadSourceIsPreferredForDisplay(t *testing.T) {
	e := testEvent()
	e.Source = "authenticated-source"
	e.Payload.Source = "komari"
	if got := ParseContent(e).Source; got != "komari" {
		t.Fatalf("display source = %q", got)
	}
}

func TestParseContentSkipsRedundantTimeAndSourceFacts(t *testing.T) {
	e := testEvent()
	e.Payload.Source = "Komari"
	e.Payload.Body = "Time: 2026-01-02 03:04:05 UTC\nSource: komari\nStatus: healthy"
	p := ParseContent(e)
	if len(p.Fields) != 1 || p.Fields[0].Label != "Status" || p.Fields[0].Value != "healthy" {
		t.Fatalf("unexpected fields=%+v", p.Fields)
	}
}

func TestSeverityResolutionRequiresAllRecoveredItems(t *testing.T) {
	mixed := ParsedContent{Severity: model.SeverityInfo, Items: []AlertItem{
		{Title: "Recovered", Severity: model.SeverityInfo},
		{Title: "Disk", Severity: model.SeverityCritical},
	}}
	sev, _, _, _, label, _ := severityInfo(mixed)
	if sev != model.SeverityCritical || label != "CRITICAL" {
		t.Fatalf("mixed severity=%q label=%q", sev, label)
	}
	pure := ParsedContent{Severity: model.SeverityWarning, Items: []AlertItem{
		{Title: "Recovered", Severity: model.SeverityInfo},
		{Title: "Recovered", Severity: model.SeverityInfo},
	}}
	sev, _, _, _, label, border := severityInfo(pure)
	if sev != model.SeverityInfo || label != "RESOLVED" || border != "#A7F3D0" {
		t.Fatalf("resolved severity=%q label=%q border=%q", sev, label, border)
	}
}

func TestEmailSubjectKeepsSeverityPrefixButHeadlineDoesNot(t *testing.T) {
	e := testEvent()
	subject, _, body := RenderEmail(e)
	if !strings.HasPrefix(subject, "严重 · ") {
		t.Fatalf("subject=%q", subject)
	}
	if !strings.Contains(body, "<h1") || strings.Contains(body, "<h1 style=\"font-size:20px;font-weight:700;line-height:1.35;color:#111827;margin:0;\">[CRITICAL]") {
		t.Fatalf("headline retained severity prefix: %q", body)
	}
}

func TestCompactHeadline(t *testing.T) {
	tests := []struct {
		name string
		view ViewModel
		want string
	}{
		{name: "host colon", view: ViewModel{Headline: "节点离线：us-west-01", Host: "us-west-01"}, want: "节点离线"},
		{name: "bracket status", view: ViewModel{Headline: "[Komari/Test] komari", Source: "komari", Host: "komari"}, want: "Komari Test"},
		{name: "emoji bracket offline", view: ViewModel{Headline: "🔴 [Komari/Offline] N100", Source: "komari", Host: "N100"}, want: "Komari Offline"},
		{name: "emoji bracket online", view: ViewModel{Headline: "🟢 [Komari/Online] N100", Source: "komari", Host: "N100"}, want: "Komari Online"},
		{name: "source prefix and host suffix", view: ViewModel{Headline: "vpskit SSH login (Rak-US-4837)", Source: "vpskit", Host: "Rak-US-4837"}, want: "SSH login"},
		{name: "host suffix", view: ViewModel{Headline: "SSH Login (Rak-US-4837)", Source: "vpskit", Host: "Rak-US-4837"}, want: "SSH Login"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := compactHeadline(tt.view); got != tt.want {
				t.Fatalf("compactHeadline() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestKomariEmojiBracketCleanupAndOnlineResolved(t *testing.T) {
	off := model.Event{EventID: "k-off", Source: "komari", Severity: model.SeverityCritical, Payload: model.Payload{Title: "🔴 [Komari/Offline] N100", Host: "N100", Source: "komari", Body: "Event: Offline\nServer: N100", Tags: []string{"offline"}}}
	subj, _, body := RenderEmail(off)
	if subj != "严重 · Komari Offline N100" {
		t.Fatalf("offline subject=%q", subj)
	}
	if strings.Contains(body, "🔴") || strings.Contains(body, "[Komari/Offline]") || !strings.Contains(body, ">Komari Offline </h1>") {
		t.Fatalf("offline body not cleaned: %q", body)
	}
	if !strings.Contains(body, `>komari</span> <span class="ar-pill"`) {
		t.Fatalf("pills lack separating space: %q", body)
	}

	on := model.Event{EventID: "k-on", Source: "komari", Severity: model.SeverityInfo, Payload: model.Payload{Title: "🟢 [Komari/Online] N100", Host: "N100", Source: "komari", Body: "Event: Online\nServer: N100", Tags: []string{"online"}}}
	onSubj, _, onBody := RenderEmail(on)
	if onSubj != "已恢复 · Komari Online N100" {
		t.Fatalf("online subject=%q", onSubj)
	}
	if strings.Contains(onBody, "🟢") || strings.Contains(onBody, "[Komari/Online]") || !strings.Contains(onBody, ">Komari Online </h1>") || !strings.Contains(onBody, "#10B981") {
		t.Fatalf("online body not resolved/cleaned: %q", onBody)
	}
}

func TestEmailSubjectKeepsFullHeadlineWhenCardCompactsIt(t *testing.T) {
	e := model.Event{EventID: "ssh-2", Source: "vpskit", Severity: model.SeverityCritical, Payload: model.Payload{Title: "SSH Login (Rak-US-4837)", Host: "Rak-US-4837", Body: "Login accepted"}}
	subject, _, body := RenderEmailWithOptions(e, Options{Locale: "en", Style: "open", Logo: "off"})
	if subject != "CRITICAL · SSH Login (Rak-US-4837)" {
		t.Fatalf("subject=%q", subject)
	}
	if !strings.Contains(body, ">SSH Login </h1>") || strings.Contains(body, ">SSH Login (Rak-US-4837) </h1>") {
		t.Fatalf("card headline was not compacted: %q", body)
	}
	_, _, card := RenderEmailWithOptions(e, Options{Locale: "en", Style: "card", Logo: "off"})
	if !strings.Contains(card, ">SSH Login </h1>") || strings.Contains(card, ">SSH Login (Rak-US-4837) </h1>") {
		t.Fatalf("card-style headline was not compacted: %q", card)
	}
}

func TestEmailOpenStripUsesSoftValueColor(t *testing.T) {
	e := model.Event{EventID: "strip-1", ReceivedAt: time.Date(2026, 12, 24, 0, 11, 19, 0, time.UTC), Payload: model.Payload{Title: "Probe failed", Body: "Probe failed\nRegion: ap-east-1"}}
	_, _, body := RenderEmailWithOptions(e, Options{Locale: "en", Style: "open", Logo: "off"})
	if !strings.Contains(body, `color:#94A3B8;">Region:`) || !strings.Contains(body, `class="ar-strip-val" style="color:#64748B;font-family:`) || !strings.Contains(body, `font-weight:500;white-space:nowrap;`) {
		t.Fatalf("soft strip colors missing: %q", body)
	}
	if !strings.Contains(body, `.ar-strip{background:`+GetTheme("apple").DarkFooter+`!important;color:#64748B!important}.ar-strip-val{color:#94A3B8!important}`) {
		t.Fatalf("dark strip colors missing: %q", body)
	}
}

func TestResolvedTelegramUsesCleanHeadline(t *testing.T) {
	e := testEvent()
	e.Payload.Title = "Recovered disk"
	e.Payload.Severity = model.SeverityInfo
	e.Severity = model.SeverityInfo
	e.Payload.Body = "Recovered: disk is healthy"
	telegram := RenderTelegramHTML(e)
	if !strings.Contains(telegram, "🟢") || strings.Contains(telegram, "[INFO]") || !strings.Contains(telegram, "Recovered disk") {
		t.Fatalf("unexpected resolved telegram output=%q", telegram)
	}
}

func TestResolvedEmailUsesResolvedSubjectPrefix(t *testing.T) {
	e := testEvent()
	e.Payload.Title = "vpskit patrol (hk-edge-01)"
	e.Payload.Severity = model.SeverityInfo
	e.Severity = model.SeverityInfo
	e.Payload.Body = "Recovered: disk is healthy"
	subject, _, body := RenderEmail(e)
	if subject != "已恢复 · vpskit patrol (hk-edge-01)" || strings.Contains(body, "View Details") {
		t.Fatalf("unexpected resolved email subject=%q body=%q", subject, body)
	}
}

func TestPassthroughSanitizesMarkup(t *testing.T) {
	e := testEvent()
	e.Payload.HTML = `<table onclick="bad"><tr><td>Vaultwarden</td></tr></table><script>alert(1)</script><a href="javascript:alert(1)">x</a>`
	subject, plain, body := RenderEmail(e)
	if !strings.Contains(subject, "严重 · ") || strings.Contains(body, "script") || strings.Contains(body, "onclick") || strings.Contains(body, "javascript:") || plain == "" {
		t.Fatalf("unsafe passthrough subject=%q plain=%q body=%q", subject, plain, body)
	}
}

func TestTelegramAndBarkAreBounded(t *testing.T) {
	e := testEvent()
	e.Payload.Body = strings.Repeat("<&>", 3000)
	telegram := RenderTelegramHTML(e)
	if len([]rune(telegram)) > 3950 || strings.Count(telegram, "<b>") != strings.Count(telegram, "</b>") || strings.Count(telegram, "<code>") != strings.Count(telegram, "</code>") || strings.Count(telegram, "<i>") != strings.Count(telegram, "</i>") || strings.Contains(telegram, "<&>") {
		t.Fatalf("invalid telegram output length=%d", len([]rune(telegram)))
	}
	title, bark := RenderBark(e)
	if !strings.HasPrefix(title, "[CRITICAL]") || len([]rune(bark)) > 1500 {
		t.Fatalf("invalid bark output title=%q length=%d", title, len([]rune(bark)))
	}
}

func TestDecoupledLayoutsLocaleThemeAndOTP(t *testing.T) {
	e := model.Event{EventID: "otp-1", Severity: model.SeverityInfo, Payload: model.Payload{Title: "Login verification", Body: "Your verification code is 849201", Source: "saas"}}
	v := BuildViewModel(e, DefaultOptions())
	if v.Layout != LayoutVerification || v.OTP != "849201" {
		t.Fatalf("verification view=%+v", v)
	}
	subject, _, email := RenderEmailWithOptions(e, Options{Locale: "en", Theme: "slate", Align: "center", Logo: "off"})
	if strings.Contains(subject, "849201") || !strings.Contains(email, "#EEF2F7") || !strings.Contains(email, "VERIFICATION CODE") {
		t.Fatalf("unexpected localized render subject=%q", subject)
	}
	if got := RenderTelegram(e, DefaultOptions()); len(got.InlineButtons) == 0 || got.InlineButtons[0][0].CopyText != "849201" {
		t.Fatalf("telegram buttons=%+v", got.InlineButtons)
	}
	bark := RenderBarkWithOptions(e, DefaultOptions())
	if bark.Copy != "849201" || bark.URL != "" {
		t.Fatalf("bark=%+v", bark)
	}
}

func TestThemeKindStylesRenderTintedBadge(t *testing.T) {
	for _, theme := range []string{"clean", "linear", "apple", "github", "morandi", "ops", "slate", "minimal"} {
		t.Run(theme, func(t *testing.T) {
			ks := GetTheme(theme).Kinds["critical"]
			_, _, body := RenderEmailWithOptions(testEvent(), Options{Locale: "en", Theme: theme, Align: "center", Logo: "off"})
			if !strings.Contains(body, fmt.Sprintf(`class="ar-badge" style="font-size:11.5px;font-weight:600;padding:3px 10px;border-radius:999px;background:%s;border:1px solid %s;color:%s;`, ks.Bg, ks.Border, ks.Ink)) {
				t.Fatalf("badge light colors missing for %s", theme)
			}
			if !strings.Contains(body, fmt.Sprintf(`background:%s;margin-right:4px;`, ks.Bar)) {
				t.Fatalf("badge dot color missing for %s", theme)
			}
			if !strings.Contains(body, fmt.Sprintf(`.ar-badge{background:%s!important;border-color:%s!important;color:%s!important}`, ks.DarkBg, ks.DarkBorder, ks.DarkInk)) {
				t.Fatalf("badge dark colors missing for %s", theme)
			}
			if !strings.Contains(body, fmt.Sprintf(`style="height:4px;background:%s;`, ks.Bar)) {
				t.Fatalf("top bar color missing for %s", theme)
			}
		})
	}
}

func TestFormatTimeUTCUsesExplicitOffsets(t *testing.T) {
	previous := time.Local
	t.Cleanup(func() { time.Local = previous })
	cases := []struct {
		zone  *time.Location
		label string
		clock string
	}{
		{time.UTC, "UTC", "00:11:19"},
		{time.FixedZone("CST", 8*3600), "UTC+8", "08:11:19"},
		{time.FixedZone("EST", -5*3600), "UTC-5", "19:11:19"},
		{time.FixedZone("IST", 5*3600+30*60), "UTC+5:30", "05:41:19"},
	}
	for _, tc := range cases {
		time.Local = tc.zone
		full, clock := formatTimeUTC(time.Date(2026, 12, 24, 0, 11, 19, 0, time.UTC))
		if !strings.HasSuffix(full, tc.label) || clock != tc.clock {
			t.Fatalf("zone %s full=%q clock=%q", tc.label, full, clock)
		}
	}
}

func TestCompactFactsBecomeDigestItems(t *testing.T) {
	e := model.Event{EventID: "ssh-1", Source: "vpskit", Route: "alerts", ReceivedAt: time.Date(2026, 12, 24, 0, 11, 19, 0, time.UTC), Payload: model.Payload{Title: "SSH login", Host: "hk-edge-01", Body: "source 192.0.2.1 service ssh.service"}}
	v := BuildViewModel(e, DefaultOptions())
	if v.Layout != LayoutDigest || len(v.Items) != 2 {
		t.Fatalf("compact facts view=%+v", v)
	}
	if v.Items[0].Title != "Source IP" || v.Items[0].Detail != "192.0.2.1" || v.Items[1].Title != "Service" || v.Items[1].Detail != "ssh.service" {
		t.Fatalf("digest items=%+v", v.Items)
	}
	if v.Items[0].Severity != model.SeverityInfo || v.Items[1].Severity != model.SeverityInfo {
		t.Fatalf("digest item severity=%+v", v.Items)
	}
	_, _, body := RenderEmail(e)
	if strings.Contains(body, `class="ar-strip"`) || strings.Count(body, `border-left:3.5px solid`) != 2 {
		t.Fatalf("digest styling=%q", body)
	}
}

func TestIPFactsStayOnOneUnwrappedTwoColumnRow(t *testing.T) {
	e := model.Event{EventID: "ip-1", Severity: model.SeverityWarning, ReceivedAt: time.Date(2026, 12, 24, 0, 11, 19, 0, time.UTC), Payload: model.Payload{Title: "Probe failed", Body: "Node probe failed\n最后活跃 IP: 198.51.100.42\n探测返回: HTTP 502"}}
	v := BuildViewModel(e, DefaultOptions())
	if v.Layout != LayoutAlert {
		t.Fatalf("IP facts layout=%s", v.Layout)
	}
	if got := buildStripFacts(v); len(got) != 2 {
		t.Fatalf("IP facts were padded: %+v", got)
	}
	_, _, body := RenderEmail(e)
	if strings.Count(body, `white-space:nowrap;text-align:center;padding:2px 8px;`) != 2 || strings.Contains(body, "主机:") {
		t.Fatalf("IP strip row=%q", body)
	}
}

func TestShortFactsFillTimeOnOneRow(t *testing.T) {
	e := model.Event{EventID: "short-1", Source: "komari", ReceivedAt: time.Date(2026, 12, 24, 0, 11, 19, 0, time.UTC), Payload: model.Payload{Title: "Test", Body: "This is a test message from komari.\nEvent: Test\nServer: komari"}}
	v := BuildViewModel(e, DefaultOptions())
	if v.Layout != LayoutAlert {
		t.Fatalf("short facts layout=%s", v.Layout)
	}
	facts := buildStripFacts(v)
	if len(facts) != 3 || facts[2].Label != "时间" {
		t.Fatalf("short facts=%+v", facts)
	}
	_, _, body := RenderEmail(e)
	if strings.Count(body, `white-space:nowrap;text-align:center;padding:2px 8px;`) != 3 || strings.Count(body, `table-layout:auto;`) < 1 {
		t.Fatalf("short strip row=%q", body)
	}
}

func TestLongFactsPackRowsWithoutBreakingKeyValuePairs(t *testing.T) {
	e := model.Event{EventID: "long-1", ReceivedAt: time.Date(2026, 12, 24, 0, 11, 19, 0, time.UTC), Payload: model.Payload{Title: "Facts", Body: "Service degraded.\nRegion: ap-east-1\nStatus: degraded\nEndpoint: api.internal.example"}}
	v := BuildViewModel(e, DefaultOptions())
	if v.Layout != LayoutAlert {
		t.Fatalf("long facts layout=%s", v.Layout)
	}
	if got := packStripRows(buildStripFacts(v), 48); len(got) != 2 {
		t.Fatalf("packed rows=%+v", got)
	}
	_, _, body := RenderEmail(e)
	if strings.Count(body, `table-layout:auto;`) < 2 || strings.Count(body, `white-space:nowrap;text-align:center;padding:2px 8px;`) != 3 {
		t.Fatalf("overflow strip=%q", body)
	}
}

func TestDigestItemsUseColoredBarsWithoutStrip(t *testing.T) {
	e := model.Event{EventID: "patrol-1", Severity: model.SeverityCritical, ReceivedAt: time.Date(2026, 12, 24, 0, 11, 19, 0, time.UTC), Payload: model.Payload{Title: "vpskit patrol", Body: "[critical] Disk: 95%\n[warning] Load: 8\nRecovered: network healthy"}}
	v := BuildViewModel(e, DefaultOptions())
	if v.Layout != LayoutDigest {
		t.Fatalf("layout=%s", v.Layout)
	}
	_, _, body := RenderEmail(e)
	if strings.Contains(body, `class="ar-strip"`) || strings.Count(body, `border-left:3.5px solid`) < 3 || !strings.Contains(body, `margin-top:24px;text-align:left;`) || !strings.Contains(body, `background:#F8FAFC;border-left:3.5px solid`) || !strings.Contains(body, `border-radius:0 12px 12px 0;padding:14px 18px;margin-bottom:12px;`) {
		t.Fatalf("digest styling=%q", body)
	}
}

func TestEmailOpenAndCardStyles(t *testing.T) {
	e := testEvent()
	_, _, open := RenderEmailWithOptions(e, Options{Locale: "en", Theme: "apple", Style: "open", Align: "smart", Logo: "off"})
	if strings.Contains(open, "%!") || !strings.Contains(open, `style="max-width:600px;background:`) || !strings.Contains(open, `border-radius:24px;overflow:hidden;box-shadow:0 4px 20px rgba(15,23,42,0.045);`) || !strings.Contains(open, `class="ar-main" style="padding:18px 44px 36px`) || !strings.Contains(open, `class="ar-strip" style="margin-top:28px;background:`) || !strings.Contains(open, `class="ar-footer" style="background:#FAFAFA;border-top:1px solid #F1F5F9;padding:20px 44px 24px;text-align:left;color:#64748B;font-size:12px;line-height:1.75;`) || !strings.Contains(open, `style="display:inline-block;padding:12px 28px;border-radius:999px;`) || !strings.Contains(open, `style="display:inline-block;background:#E8ECF1;color:#838D9D;padding:2px 10px;border-radius:999px;margin:0 6px 0 0;font-size:11px;font-weight:500;`) {
		t.Fatalf("open style missing D2 structure: %s", open)
	}
	if strings.Index(open, `style="margin:28px auto 0;`) > strings.Index(open, `class="ar-strip"`) {
		t.Fatalf("open buttons are below strip")
	}
	_, _, card := RenderEmailWithOptions(e, Options{Locale: "en", Theme: "apple", Style: "card", Align: "smart", Logo: "off"})
	if !strings.Contains(card, `class="ar-inner"`) {
		t.Fatalf("card style lost inner panel")
	}
}

func TestExtractOTPAllowsUUIDAndColonContext(t *testing.T) {
	if got := extractOTP("验证码：849201\nrequest 550e8400-e29b-41d4-a716-446655440000"); got != "849201" {
		t.Fatalf("otp=%q", got)
	}
}

func TestDOMExtractionRejectsUnsafeAndTrackingContent(t *testing.T) {
	x := ExtractFromHTML(`<div>One</div><div>Two<br>Three</div><script>hidden</script><a href="javascript:bad">bad</a><a href="https://user:pass@evil.test/x">bad</a><a href="https://example.test/unsubscribe">noise</a><a href="https://example.test/go">Go</a><img src="https://example.test/1x1.gif" width="1" height="1"><img alt="Brand logo" src="https://example.test/logo.png">`)
	if strings.Contains(x.Text, "hidden") || len(x.Links) != 1 || x.LogoURL == "" || !strings.Contains(x.Text, "One\nTwo") {
		t.Fatalf("extracted=%+v", x)
	}
	safe := SanitizeHTML(`<div onclick="bad"><script>x</script><a href="javascript:bad">x</a><b>ok</b></div>`)
	if strings.Contains(safe, "script") || strings.Contains(safe, "onclick") || strings.Contains(safe, "javascript") || !strings.Contains(safe, "ok") {
		t.Fatalf("sanitized=%q", safe)
	}
}

func TestDOMExtractionRejectsPrivateAndInternalLogos(t *testing.T) {
	for _, src := range []string{"https://127.0.0.2/logo.png", "https://10.0.0.5/logo.png", "https://192.168.1.1/logo.png", "https://intranet.internal/logo.png"} {
		x := ExtractFromHTML(`<img alt="logo" src="` + src + `">`)
		if x.LogoURL != "" {
			t.Fatalf("unsafe logo %q accepted as %q", src, x.LogoURL)
		}
	}
}

func TestSanitizeHTMLTruncatesUTF8AtTagBoundary(t *testing.T) {
	got := SanitizeHTML(`<p>` + strings.Repeat("界", maxHTMLBytes) + `</p>`)
	if !utf8.ValidString(got) {
		t.Fatal("sanitized HTML is not valid UTF-8")
	}
	if _, err := h.Parse(strings.NewReader(got)); err != nil {
		t.Fatalf("sanitized HTML has an invalid tag boundary: %v", err)
	}
	if strings.HasSuffix(got, "<") || strings.Contains(got, "<p>界</p><") {
		t.Fatalf("sanitized HTML appears truncated inside a tag: %q", got[len(got)-32:])
	}
}

func TestTruncateTelegramHTMLPreservesTagsAfterPlainText(t *testing.T) {
	input := "prefix text <b>bold content</b> <code>123456</code> <blockquote>quoted text</blockquote> <a href=\"https://example.com\">link text</a>"
	got := truncateTelegramHTML(input, 42)
	if len([]rune(got)) > 42 || strings.Contains(got, "<b>bold content</b>") && !strings.Contains(got, "</b>") {
		t.Fatalf("invalid truncation %q", got)
	}
	if strings.Contains(got, "prefix text <") && !strings.Contains(got, "</b>") && strings.Contains(got, "<b>") {
		t.Fatalf("unbalanced tag %q", got)
	}
}
