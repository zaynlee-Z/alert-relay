package render

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/zaynlee-Z/alert-relay/internal/model"
)

type Kind string

const (
	KindCritical     Kind = "critical"
	KindWarning      Kind = "warning"
	KindResolved     Kind = "resolved"
	KindVerification Kind = "verification"
	KindNotice       Kind = "notice"
)

type Layout string

const (
	LayoutVerification Layout = "verification"
	LayoutDigest       Layout = "digest"
	LayoutAlert        Layout = "alert"
)

type ViewModel struct {
	Kind                                                                                  Kind
	Layout                                                                                Layout
	Locale                                                                                LocalePack
	Theme                                                                                 Theme
	Title, Headline, OTP, OTPHint, Summary, Host, Source, Time, ShortTime, Route, EventID string
	PrimaryLines, SecondaryLines                                                          []string
	Items                                                                                 []AlertItem
	Fields, Facts                                                                         []model.Field
	Actions                                                                               []model.ActionLink
	LogoURL                                                                               string
	Pills                                                                                 []string
	RepeatCount                                                                           int
	Severity                                                                              model.Severity
}

func formatTimeUTC(t time.Time) (full string, clock string) {
	if t.IsZero() {
		t = time.Now()
	}
	local := t.In(time.Local)
	_, offset := local.Zone()
	tzLabel := "UTC"
	if offset != 0 {
		if offset%3600 == 0 {
			tzLabel = fmt.Sprintf("UTC%+d", offset/3600)
		} else {
			sign := "+"
			if offset < 0 {
				sign = "-"
			}
			abs := offset
			if abs < 0 {
				abs = -abs
			}
			tzLabel = fmt.Sprintf("UTC%s%d:%02d", sign, abs/3600, (abs%3600)/60)
		}
	}
	localClock := local.Format("15:04:05")
	return local.Format("2006-01-02 15:04:05") + " " + tzLabel, localClock
}

type AlertItem struct {
	Title, Detail string
	Severity      model.Severity
}
type ParsedContent struct {
	Title, Host, Source, Time, Route, EventID string
	Severity                                  model.Severity
	Fields                                    []model.Field
	Items                                     []AlertItem
	BodyLines                                 []string
	Tags                                      []string
}

var (
	leadingEmojiRE   = regexp.MustCompile(`^(?:[\x{1F300}-\x{1FAFF}\x{2600}-\x{27BF}\x{FE0E}\x{FE0F}\x{200D}]|\s)+`)
	leadingBracketRE = regexp.MustCompile(`^\[([^\[\]]+)\]\s*`)
	severityPrefixRE = regexp.MustCompile(`(?i)^\s*\[(critical|warn|warning|info|resolved)\]\s*`)
	onlineWordRE     = regexp.MustCompile(`(?i)(?:\bonline\b|\bresolved\b|\brecovered\b|已恢复|恢复|上线)`)
	offlineWordRE    = regexp.MustCompile(`(?i)(?:\boffline\b|\bdown\b|离线|宕机|失联|不可达)`)
	alertRE          = regexp.MustCompile(`(?i)^\s*\[(critical|warning|warn|info)\]\s*([^:：]+?)(?:\s*[:：]\s*(.*))?$`)
	factRE           = regexp.MustCompile(`^\s*([^:：]{1,32})\s*[:：]\s*(.+?)\s*$`)
	sourceServiceRE  = regexp.MustCompile(`(?i)^\s*source\s+([^\s]+)\s+service\s+([^\s]+)\s*$`)
	otpContextRE     = regexp.MustCompile(`(?i)(验证码|校验码|动态码|安全码|verification\s+code|security\s+code|login\s+code|one[- ]time|passcode|otp|2fa|pin\s+code)`)
	otpCodeRE        = regexp.MustCompile(`(?i)\b(?:\d{4,8}|[A-Z]{3}-\d{3}|\d{3}-\d{3})\b`)
	uuidRE           = regexp.MustCompile(`(?i)\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b`)
	urlRE            = regexp.MustCompile(`https?://[^\s<>"']+`)
	ipv4RE           = regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?\b`)
	ipv6RE           = regexp.MustCompile(`(?i)\b(?:[0-9a-f]{0,4}:){2,7}[0-9a-f:]{0,4}(?::\d+)?\b`)
	isoDateRE        = regexp.MustCompile(`\b\d{4}-\d{2}-\d{2}\b`)
	isoTimeRE        = regexp.MustCompile(`\b\d{2}:\d{2}:\d{2}\b`)
	longHexRE        = regexp.MustCompile(`(?i)\b[0-9a-f]{10,}\b`)
	otpNoiseRE       = regexp.MustCompile(`(?i)(?:\b\d{1,5}:\d{1,5}\b|\b\d+\s*(?:ms|s|sec|secs|minutes?|mins?)\b|[$€¥]\s*\d|\d+\s*%)`)
)

func severityKind(e model.Event, body string, items []AlertItem) Kind {
	titleLower := strings.ToLower(cleanHeadline(e.Payload.Title))
	if strings.HasPrefix(titleLower, "resolved") || strings.HasPrefix(titleLower, "recovered") {
		return KindResolved
	}
	for _, i := range items {
		if !strings.EqualFold(i.Title, "recovered") && i.Severity == model.SeverityCritical {
			return KindCritical
		}
		if !strings.EqualFold(i.Title, "recovered") && i.Severity == model.SeverityWarning {
			return KindWarning
		}
	}
	if hasRecovered(body, items) {
		return KindResolved
	}
	switch e.Severity {
	case model.SeverityCritical:
		return KindCritical
	case model.SeverityWarning:
		return KindWarning
	}
	if e.Payload.Severity == model.SeverityCritical {
		return KindCritical
	}
	if e.Payload.Severity == model.SeverityWarning {
		return KindWarning
	}
	if onlineWordRE.MatchString(titleLower) && !offlineWordRE.MatchString(titleLower) {
		return KindResolved
	}
	return KindNotice
}
func hasRecovered(body string, items []AlertItem) bool {
	if len(items) == 0 {
		return strings.Contains(strings.ToLower(body), "recovered:")
	}
	for _, i := range items {
		if !strings.EqualFold(i.Title, "recovered") {
			return false
		}
	}
	return true
}
func extractOTP(body string) string {
	if !otpContextRE.MatchString(body) {
		return ""
	}
	scrubbed := urlRE.ReplaceAllString(body, " ")
	scrubbed = uuidRE.ReplaceAllString(scrubbed, " ")
	scrubbed = ipv4RE.ReplaceAllString(scrubbed, " ")
	scrubbed = ipv6RE.ReplaceAllString(scrubbed, " ")
	scrubbed = isoDateRE.ReplaceAllString(scrubbed, " ")
	scrubbed = isoTimeRE.ReplaceAllString(scrubbed, " ")
	scrubbed = longHexRE.ReplaceAllString(scrubbed, " ")
	matches := otpCodeRE.FindAllString(scrubbed, -1)
	uniq := map[string]bool{}
	ordered := []string{}
	for _, m := range matches {
		v := strings.ToUpper(strings.TrimSpace(m))
		digits := strings.ReplaceAll(v, "-", "")
		if len(digits) == 4 && digits >= "1900" && digits <= "2099" {
			continue
		}
		if idx := strings.Index(scrubbed, m); idx >= 0 {
			after := scrubbed[idx+len(m):]
			lo, hi := idx-16, idx+len(m)+16
			if lo < 0 {
				lo = 0
			}
			if hi > len(scrubbed) {
				hi = len(scrubbed)
			}
			if otpNoiseRE.MatchString(scrubbed[lo:hi]) {
				continue
			}
			if strings.HasPrefix(after, "%") || strings.HasPrefix(after, "s") {
				continue
			}
		}
		if n, err := strconv.Atoi(digits); err == nil && len(digits) == 4 && n >= 1900 && n <= 2099 {
			continue
		}
		if strings.ContainsAny(v, "abcdefABCDEF") && len(v) > 8 {
			continue
		}
		uniq[v] = true
		ordered = append(ordered, v)
	}
	if len(uniq) >= 3 || len(ordered) == 0 {
		return ""
	}
	return ordered[0]
}
func cleanHeadline(s string, _ ...model.Severity) string {
	s = strings.TrimSpace(s)
	for {
		prev := s
		s = strings.TrimSpace(leadingEmojiRE.ReplaceAllString(s, ""))
		for severityPrefixRE.MatchString(s) {
			s = strings.TrimSpace(severityPrefixRE.ReplaceAllString(s, ""))
		}
		if m := leadingBracketRE.FindStringSubmatchIndex(s); m != nil {
			inner := strings.TrimSpace(strings.ReplaceAll(s[m[2]:m[3]], "/", " "))
			inner = strings.Join(strings.Fields(inner), " ")
			rest := strings.TrimSpace(s[m[1]:])
			if inner != "" && rest != "" {
				s = inner + " " + rest
			} else if inner != "" {
				s = inner
			} else {
				s = rest
			}
		}
		if s == prev {
			break
		}
	}
	return strings.TrimSpace(s)
}
func parseLines(body string) []string {
	body = strings.ReplaceAll(body, "\r\n", "\n")
	raw := strings.Split(body, "\n")
	out := make([]string, 0, len(raw))
	for _, l := range raw {
		l = strings.TrimSpace(l)
		if l != "" {
			out = append(out, l)
		}
	}
	return out
}
func BuildViewModel(e model.Event, opts Options) ViewModel {
	loc := GetLocale(opts.Locale)
	theme := GetTheme(opts.Theme)
	body := strings.TrimSpace(e.Payload.Body)
	links := append([]model.ActionLink(nil), e.Payload.ExtractedLinks...)
	logo := e.Payload.LogoURL
	if e.Payload.HTML != "" {
		x := ExtractFromHTML(e.Payload.HTML)
		if body == "" && x.Text != "" {
			body = x.Text
		}
		links = append(links, x.Links...)
		if logo == "" {
			logo = x.LogoURL
		}
	}
	if u, ok := safePublicHTTPSURL(logo); ok {
		logo = u.String()
	} else {
		logo = ""
	}
	lines := parseLines(body)
	p := ParsedContent{Title: strings.TrimSpace(e.Payload.Title), Host: strings.TrimSpace(e.Payload.Host), Source: strings.TrimSpace(e.Payload.Source), Severity: e.Severity, EventID: e.EventID, Route: e.Route, Tags: e.Payload.Tags}
	if p.Source == "" {
		p.Source = e.Source
	}
	if p.Host == "" {
		p.Host = p.Source
	}
	if p.Severity == "" {
		p.Severity = e.Payload.Severity
	}
	var shortTime string
	p.Time, shortTime = formatTimeUTC(e.ReceivedAt)
	fields := append([]model.Field(nil), e.Payload.Fields...)
	primary := []string{}
	secondary := []string{}
	items := []AlertItem{}
	bulletCandidates := []string{}
	for _, line := range lines {
		if m := alertRE.FindStringSubmatch(line); m != nil {
			s := model.SeverityInfo
			if strings.EqualFold(m[1], "critical") {
				s = model.SeverityCritical
			} else if strings.EqualFold(m[1], "warning") || strings.EqualFold(m[1], "warn") {
				s = model.SeverityWarning
			}
			items = append(items, AlertItem{Title: strings.TrimSpace(m[2]), Detail: strings.TrimSpace(m[3]), Severity: s})
			continue
		}
		if strings.HasPrefix(strings.ToLower(line), "recovered:") {
			items = append(items, AlertItem{Title: "Recovered", Detail: strings.TrimSpace(line[len("recovered:"):]), Severity: model.SeverityInfo})
			continue
		}
		if m := sourceServiceRE.FindStringSubmatch(line); m != nil {
			fields = append(fields, model.Field{Label: "Source IP", Value: m[1], Monospace: true})
			fields = append(fields, model.Field{Label: "Service", Value: m[2], Monospace: true})
			continue
		}
		if strings.HasPrefix(line, "- ") || strings.HasPrefix(line, "• ") || strings.HasPrefix(line, "* ") {
			bulletCandidates = append(bulletCandidates, strings.TrimSpace(line[2:]))
			continue
		}
		if m := factRE.FindStringSubmatch(line); m != nil {
			label, val := strings.TrimSpace(m[1]), strings.TrimSpace(m[2])
			low := strings.ToLower(label)
			if low == "message" || low == "detail" || low == "details" {
				primary = append(primary, val)
			} else if low == "time" || low == "source" && strings.EqualFold(val, p.Source) || low == "host" && strings.EqualFold(val, p.Host) {
				continue
			} else {
				fields = append(fields, model.Field{Label: label, Value: val})
			}
			continue
		}
		primary = append(primary, line)
	}
	if len(bulletCandidates) >= 2 {
		for _, line := range bulletCandidates {
			items = append(items, AlertItem{Detail: line, Severity: model.SeverityInfo})
		}
	} else {
		primary = append(primary, bulletCandidates...)
	}
	// Structured fields become digest items when the payload has no prose.
	fieldsAsItems := false
	if len(primary) == 0 && len(items) == 0 && len(fields) >= 2 {
		fieldsAsItems = true
		itemSeverity := p.Severity
		if itemSeverity == "" {
			itemSeverity = model.SeverityInfo
		}
		for _, f := range fields {
			items = append(items, AlertItem{Title: f.Label, Detail: f.Value, Severity: itemSeverity})
		}
	}
	otp := extractOTP(strings.TrimSpace(e.Payload.Title + "\n" + body))
	kind := severityKind(e, body, items)
	if otp != "" {
		kind = KindVerification
	}
	layout := LayoutAlert
	if otp != "" {
		layout = LayoutVerification
	} else if len(items) >= 2 || (len(items) == 1 && len(primary) == 0 && len(fields) >= 2) {
		layout = LayoutDigest
	}
	for _, f := range fields {
		secondary = append(secondary, f.Label+": "+f.Value)
	}
	if len(primary) > 2 {
		secondary = append(secondary, primary[1:]...)
		primary = primary[:1]
	}
	var actions []model.ActionLink
	addAction := func(a model.ActionLink) {
		if len(actions) >= 2 {
			return
		}
		u, ok := safeURL(a.URL, true)
		if !ok || noisyURL(u, a.Label) {
			return
		}
		for _, x := range actions {
			if x.URL == u.String() {
				return
			}
		}
		a.URL = u.String()
		a.Label = cleanLabel(a.Label)
		if a.Label == "" {
			a.Label = loc.DefaultOpen
		}
		actions = append(actions, a)
	}
	if strings.TrimSpace(e.Payload.ActionURL) != "" {
		addAction(model.ActionLink{Label: e.Payload.ActionLabel, URL: e.Payload.ActionURL})
	}
	for _, a := range links {
		addAction(a)
	}
	if len(actions) < 2 {
		for _, raw := range urlRE.FindAllString(body, -1) {
			addAction(model.ActionLink{URL: strings.TrimRight(raw, ".,);]"), Label: loc.DefaultOpen})
			if len(actions) >= 2 {
				break
			}
		}
	}
	pills := []string{}
	addPill := func(v string) {
		v = strings.TrimSpace(strings.TrimPrefix(v, "#"))
		if v == "" {
			return
		}
		if strings.Contains(v, " · ") {
			v = strings.TrimSpace(strings.Split(v, " · ")[0])
		}
		for _, x := range pills {
			if strings.EqualFold(x, v) {
				return
			}
		}
		pills = append(pills, v)
	}
	if p.Source != "" {
		addPill(p.Source)
	}
	for _, t := range p.Tags {
		addPill(t)
	}
	headline := cleanHeadline(p.Title)
	if headline == "" {
		headline = loc.Untitled
	}
	summary := strings.Join(primary, " ")
	if summary == "" && len(items) > 0 {
		summary = items[0].Detail
	}
	if summary == "" {
		summary = headline
	}
	summary = strings.Join(strings.Fields(summary), " ")
	facts := append([]model.Field(nil), fields...)
	if fieldsAsItems {
		facts = nil
	}
	return ViewModel{Kind: kind, Layout: layout, Locale: loc, Theme: theme, Title: p.Title, Headline: headline, OTP: otp, OTPHint: loc.OTPHint, Summary: summary, Host: p.Host, Source: p.Source, Time: p.Time, ShortTime: shortTime, Route: p.Route, EventID: e.EventID, PrimaryLines: primary, SecondaryLines: secondary, Items: items, Fields: fields, Facts: facts, Actions: actions, LogoURL: logo, Pills: pills, RepeatCount: e.RepeatCount, Severity: e.Severity}
}
func ParseContent(e model.Event) ParsedContent {
	v := BuildViewModel(e, DefaultOptions())
	return ParsedContent{Title: v.Title, Host: v.Host, Source: v.Source, Time: v.Time, EventID: v.EventID, Severity: v.Severity, Fields: v.Fields, Items: v.Items, BodyLines: v.PrimaryLines, Tags: e.Payload.Tags, Route: e.Route}
}
func looksMonospace(v string) bool {
	return regexp.MustCompile(`^[A-Za-z0-9._:/-]+$`).MatchString(strings.TrimSpace(v))
}
