package render

import (
	"fmt"
	"html"
	"net"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/zaynlee-Z/alert-relay/internal/config"
	"github.com/zaynlee-Z/alert-relay/internal/model"
)

type Options struct{ Locale, Theme, Style, Align, Logo string }

func DefaultOptions() Options {
	return Options{Locale: "zh", Theme: "apple", Style: "open", Align: "smart", Logo: "auto"}
}
func OptionsFromConfig(c config.RenderConfig) Options {
	o := DefaultOptions()
	if c.Locale != "" {
		o.Locale = c.Locale
	}
	if c.Theme != "" {
		o.Theme = c.Theme
	}
	if c.Style != "" {
		o.Style = c.Style
	}
	if c.Align != "" {
		o.Align = c.Align
	}
	if c.Logo != "" {
		o.Logo = c.Logo
	}
	return o
}

func buildStripFacts(v ViewModel) []model.Field {
	if v.Layout == LayoutDigest {
		return nil
	}
	out := make([]model.Field, 0, 3)
	seen := func(label string) bool {
		label = strings.ToLower(strings.TrimSpace(label))
		for _, f := range out {
			if strings.ToLower(strings.TrimSpace(f.Label)) == label {
				return true
			}
		}
		return false
	}
	appendFact := func(f model.Field) {
		f.Label = strings.TrimSpace(f.Label)
		f.Value = strings.TrimSpace(f.Value)
		if f.Label == "" || f.Value == "" || seen(f.Label) {
			return
		}
		out = append(out, f)
	}
	for _, f := range v.Facts {
		appendFact(f)
	}
	wideStrip := len(out) >= 2 && (hasIPFact(out) || stripFactsContentUnits(out) >= 30)
	keyIn := func(keys ...string) bool {
		for _, key := range keys {
			if seen(key) {
				return true
			}
		}
		return false
	}
	valueEquals := func(value string) bool {
		for _, f := range out {
			if strings.EqualFold(strings.TrimSpace(f.Value), strings.TrimSpace(value)) {
				return true
			}
		}
		return false
	}
	for _, candidate := range []model.Field{
		{Label: v.Locale.HostLabel, Value: v.Host, Monospace: true},
		{Label: v.Locale.TimeLabel, Value: v.ShortTime, Monospace: true},
		{Label: v.Locale.SourceLabel, Value: v.Source, Monospace: true},
	} {
		if len(out) >= 3 || (wideStrip && len(out) >= 2) {
			break
		}
		if strings.TrimSpace(candidate.Value) == "" || (keyIn("host", "server", "node", "主机", "节点", "服务器") && strings.EqualFold(strings.TrimSpace(candidate.Label), v.Locale.HostLabel)) {
			continue
		}
		if strings.EqualFold(strings.TrimSpace(candidate.Label), v.Locale.TimeLabel) && keyIn("time", "timestamp", "时间") {
			continue
		}
		if strings.EqualFold(strings.TrimSpace(candidate.Label), v.Locale.SourceLabel) && (keyIn("source", "来源") || valueEquals(v.Source)) {
			continue
		}
		candidateUnits := stripFactsContentUnits(append(append([]model.Field(nil), out...), candidate))
		if len(out) >= 2 && candidateUnits > 46 {
			continue
		}
		appendFact(candidate)
	}
	return out
}

func displayUnits(s string) int {
	units := 0
	for _, r := range s {
		if r >= 0x1100 {
			units += 2
		} else {
			units++
		}
	}
	return units
}

func hasIPFact(facts []model.Field) bool {
	for _, f := range facts {
		if strings.Contains(strings.ToLower(f.Label), "ip") || net.ParseIP(strings.TrimSpace(f.Value)) != nil || ipv4RE.MatchString(f.Value) {
			return true
		}
	}
	return false
}

func stripFactUnits(f model.Field) int {
	return displayUnits(f.Label) + 2 + displayUnits(f.Value)
}

func stripFactsUnits(facts []model.Field) int {
	units := 0
	for _, f := range facts {
		units += stripFactUnits(f)
	}
	if len(facts) > 1 {
		units += (len(facts) - 1) * 4
	}
	return units
}

func stripFactsContentUnits(facts []model.Field) int {
	units := 0
	for _, f := range facts {
		units += stripFactUnits(f)
	}
	return units
}

func packStripRows(facts []model.Field, maxUnits int) [][]model.Field {
	rows := make([][]model.Field, 0)
	for _, fact := range facts {
		if len(rows) == 0 {
			rows = append(rows, []model.Field{fact})
			continue
		}
		current := rows[len(rows)-1]
		candidate := append(append([]model.Field(nil), current...), fact)
		if len(current) < 3 && !(hasIPFact(candidate) && len(current) >= 2) && stripFactsUnits(candidate) <= maxUnits {
			rows[len(rows)-1] = candidate
			continue
		}
		rows = append(rows, []model.Field{fact})
	}
	return rows
}

type TelegramButton struct{ Text, URL, CopyText string }
type TelegramMessage struct {
	HTML, Plain   string
	InlineButtons [][]TelegramButton
}
type BarkMessage struct{ Title, Subtitle, Body, Copy, URL, Level string }

func kindLabel(v ViewModel) string {
	switch v.Kind {
	case KindCritical:
		return v.Locale.Critical
	case KindWarning:
		return v.Locale.Warning
	case KindResolved:
		return v.Locale.Resolved
	case KindVerification:
		return v.Locale.Verification
	default:
		return v.Locale.Notice
	}
}
func statusPrefix(v ViewModel) string { return kindLabel(v) + " · " }
func accent(v ViewModel) string {
	if v.Kind == KindVerification {
		return v.Theme.Accents["verification"]
	}
	if c := v.Theme.Accents[string(v.Kind)]; c != "" {
		return c
	}
	return v.Theme.Accents["notice"]
}
func kindStyle(v ViewModel) KindStyle {
	if ks, ok := v.Theme.Kinds[string(v.Kind)]; ok {
		return ks
	}
	return v.Theme.Kinds["notice"]
}
func repeatText(v ViewModel) string {
	if v.RepeatCount < 2 {
		return ""
	}
	n := v.RepeatCount
	if n > 9 {
		return "9+"
	}
	return fmt.Sprintf("%d", n)
}
func safeAction(raw string) string {
	u, ok := safeURL(raw, true)
	if !ok {
		return ""
	}
	return u.String()
}
func validAction(raw string) string { return safeAction(raw) }

// cleanTitle is retained for callers of the former renderer internals.
func cleanTitle(title string, sev model.Severity) string {
	prefix := "[INFO] "
	if sev == model.SeverityCritical {
		prefix = "[CRITICAL] "
	} else if sev == model.SeverityWarning {
		prefix = "[WARN] "
	}
	return prefix + cleanHeadline(title)
}

func compactHeadline(v ViewModel) string {
	original := cleanHeadline(v.Headline)
	headline := strings.TrimSpace(original)
	strip := func(value, suffix string) (string, bool) {
		if suffix == "" || len(value) < len(suffix) || !strings.EqualFold(value[len(value)-len(suffix):], suffix) {
			return value, false
		}
		return strings.TrimSpace(value[:len(value)-len(suffix)]), true
	}
	stripTrailing := func(value, token string) (string, bool) {
		if token == "" {
			return value, false
		}
		for _, suffix := range []string{
			" (" + token + ")",
			"(" + token + ")",
			"（" + token + "）",
			": " + token,
			":" + token,
			"： " + token,
			"：" + token,
			" - " + token,
			" " + token,
		} {
			if stripped, ok := strip(value, suffix); ok {
				return stripped, true
			}
		}
		return value, false
	}
	for {
		stripped := false
		for _, token := range []string{v.Host, v.Source} {
			var changed bool
			headline, changed = stripTrailing(headline, token)
			if changed {
				stripped = true
				break
			}
		}
		if !stripped {
			break
		}
	}
	if v.Source != "" {
		for _, prefix := range []string{v.Source + " ", v.Source + ": ", v.Source + "："} {
			if len(headline) >= len(prefix) && strings.EqualFold(headline[:len(prefix)], prefix) {
				candidate := strings.TrimSpace(headline[len(prefix):])
				if len(strings.Fields(candidate)) >= 2 {
					headline = candidate
				}
				break
			}
		}
	}
	if strings.HasPrefix(headline, "[") && strings.HasSuffix(headline, "]") {
		headline = strings.TrimSpace(strings.TrimSuffix(strings.TrimPrefix(headline, "["), "]"))
		headline = strings.ReplaceAll(headline, "/", " ")
		headline = strings.Join(strings.Fields(headline), " ")
	}
	if headline == "" {
		return original
	}
	return headline
}

func RenderEmailWithOptions(e model.Event, opts Options) (subject, plain, body string) {
	v := BuildViewModel(e, opts)
	style := strings.ToLower(strings.TrimSpace(opts.Style))
	if style == "" {
		style = "open"
	}
	subject = statusPrefix(v) + v.Headline
	if v.OTP != "" {
		subject = strings.ReplaceAll(subject, v.OTP, "")
		subject = strings.Join(strings.Fields(subject), " ")
	}
	if v.RepeatCount >= 2 {
		subject += fmt.Sprintf(" (×%d)", v.RepeatCount)
	}
	subject = model.SanitizeHeader(subject)
	var p strings.Builder
	p.WriteString(statusPrefix(v) + v.Headline)
	if v.RepeatCount >= 2 {
		fmt.Fprintf(&p, " (×%d)", v.RepeatCount)
	}
	p.WriteByte('\n')
	if v.Host != "" {
		fmt.Fprintf(&p, "Host: %s\n", v.Host)
	}
	if v.Source != "" {
		fmt.Fprintf(&p, "Source: %s\n", v.Source)
	}
	if v.OTP != "" {
		fmt.Fprintf(&p, "%s: %s\n", v.Locale.OTPLabel, v.OTP)
	}
	if len(v.PrimaryLines) > 0 {
		p.WriteString(strings.Join(v.PrimaryLines, " ") + "\n")
	}
	for _, l := range v.SecondaryLines {
		p.WriteString(l + "\n")
	}
	for _, a := range v.Actions {
		fmt.Fprintf(&p, "%s: %s\n", a.Label, a.URL)
	}
	p.WriteString("---\n")
	plainMeta := []string{}
	if v.Host != "" {
		plainMeta = append(plainMeta, v.Host)
	}
	if v.Time != "" {
		plainMeta = append(plainMeta, v.Time)
	}
	plainMeta = append(plainMeta, v.Pills...)
	if v.EventID != "" {
		plainMeta = append(plainMeta, v.EventID)
	}
	p.WriteString(strings.Join(plainMeta, " · "))
	htmlMeta := []string{}
	if v.Host != "" {
		htmlMeta = append(htmlMeta, v.Host)
	}
	if v.Time != "" {
		htmlMeta = append(htmlMeta, v.Time)
	}
	if v.EventID != "" {
		htmlMeta = append(htmlMeta, v.EventID)
	}
	esc := html.EscapeString
	t := v.Theme
	ks := kindStyle(v)
	align := "center"
	if opts.Align == "left" || (opts.Align == "smart" && v.Layout == LayoutDigest) {
		align = "left"
	}
	logo := ""
	if opts.Logo != "off" && v.LogoURL != "" {
		logo = fmt.Sprintf(`<img src="%s" alt="logo" style="height:22px;max-width:140px;object-fit:contain;background:#fff;border-radius:6px;padding:3px;" />`, esc(v.LogoURL))
	}
	otp := ""
	pre := esc(v.Summary)
	if v.OTP != "" {
		pre = esc(v.OTP + " " + v.Summary)
		otp = fmt.Sprintf(`<div class="ar-sub" style="font-size:12px;font-weight:600;margin-bottom:6px;">%s</div><div class="ar-otp" style="border:1px dashed %s;border-radius:8px;padding:12px 10px;text-align:center;font:700 30px ui-monospace,Menlo,monospace;letter-spacing:.22em;user-select:all;margin-bottom:8px;">%s</div><div class="ar-sub" style="font-size:12px;font-weight:400;margin-bottom:8px;">%s</div>`, esc(v.Locale.OTPLabel), t.Accents["verification"], esc(v.OTP), esc(v.Locale.OTPHint))
	}
	status := esc(kindLabel(v))
	repeat := ""
	if v.RepeatCount >= 2 {
		repeat = fmt.Sprintf(`<span class="ar-repeat" title="%s" style="display:inline-block;vertical-align:top;margin:0 0 0 5px;width:15px;height:15px;padding:0;line-height:15px;font-size:9.5px;font-weight:600;font-family:'SFMono-Regular',Menlo,monospace;text-align:center;border-radius:50%%;background:#F1F5F9;color:#64748B;border:1px solid #CBD5E1;">%s</span>`, esc(v.Locale.Repeat(v.RepeatCount)), repeatText(v))
	}
	items := ""
	for _, i := range v.Items {
		itemAccent := accent(v)
		if i.Severity == model.SeverityCritical {
			itemAccent = t.Accents["critical"]
		}
		if i.Severity == model.SeverityWarning {
			itemAccent = t.Accents["warning"]
		}
		if strings.EqualFold(i.Title, "recovered") {
			itemAccent = v.Theme.Kinds["resolved"].Bar
		}
		label := esc(i.Title)
		detail := esc(i.Detail)
		if v.Layout == LayoutDigest && style == "open" {
			if label == "" {
				items += fmt.Sprintf(`<div class="ar-item" style="background:#F8FAFC;border-left:3.5px solid %s;border-radius:0 12px 12px 0;padding:14px 18px;margin-bottom:12px;font-size:13px;font-weight:400;color:#64748B;">%s</div>`, itemAccent, detail)
			} else {
				items += fmt.Sprintf(`<div class="ar-item" style="background:#F8FAFC;border-left:3.5px solid %s;border-radius:0 12px 12px 0;padding:14px 18px;margin-bottom:12px;"><b style="font-size:15px;font-weight:600;">%s</b><div style="font-size:13px;font-weight:400;color:#64748B;margin-top:3px;">%s</div></div>`, itemAccent, label, detail)
			}
		} else if label == "" {
			items += fmt.Sprintf(`<div class="ar-item" style="padding:8px 10px;margin:4px 0;background:%s;border-left:3px solid %s;font-size:12.5px;font-weight:400;color:#64748B;">%s</div>`, t.Item, itemAccent, detail)
		} else {
			items += fmt.Sprintf(`<div class="ar-item" style="padding:8px 10px;margin:4px 0;background:%s;border-left:3px solid %s;"><b style="font-size:15px;">%s</b><div style="font-size:12.5px;font-weight:400;color:#64748B;">%s</div></div>`, t.Item, itemAccent, label, detail)
		}
	}
	buttons := ""
	for i, a := range v.Actions {
		cls := "ar-btn-primary"
		bg := t.Primary
		color := t.PrimaryInk
		border := "none"
		if i > 0 {
			cls = "ar-btn-sec"
			bg = t.Secondary
			color = t.SecondaryInk
			border = "1px solid " + t.SecondaryBorder
		}
		buttons += fmt.Sprintf(`<a class="%s" href="%s" style="display:inline-block;padding:10px 16px;border-radius:%s;background:%s;color:%s;border:%s;text-decoration:none;font-weight:600;margin:4px;">%s</a>`, cls, esc(a.URL), t.RadiusButton, bg, color, border, esc(a.Label))
	}
	pills := ""
	for i, x := range v.Pills {
		if i > 0 {
			pills += " "
		}
		if style == "open" {
			pills += fmt.Sprintf(`<span class="ar-pill" style="display:inline-block;background:%s;color:%s;padding:2px 10px;border-radius:999px;margin:0 6px 0 0;font-size:11px;font-weight:500;">%s</span>`, t.FooterPill, t.FooterPillInk, esc(x))
		} else {
			pills += fmt.Sprintf(`<span class="ar-pill" style="display:inline-block;background:%s;color:%s;border-radius:10px;padding:2px 7px;margin:3px;font-size:11px;">%s</span>`, t.FooterPill, t.FooterPillInk, esc(x))
		}
	}
	primaryHTML := ""
	for _, line := range v.PrimaryLines {
		lineHTML := esc(line)
		if len(v.Host) >= 3 {
			chipStyle := `display:inline-block;padding:2px 6px;border-radius:6px;background:` + t.Chip + `;border:1px solid ` + t.ChipBorder + `;color:` + t.ChipInk + `;font-size:12px;font-weight:600;`
			if style == "open" {
				chipStyle = `display:inline-block;padding:1px 8px;border-radius:7px;background:` + t.Chip + `;border:1px solid ` + t.ChipBorder + `;color:` + t.ChipInk + `;font-size:13.5px;font-weight:600;`
			}
			chip := `<span class="ar-chip" style="` + chipStyle + `">` + esc(v.Host) + `</span>`
			if replaced, ok := standaloneHostChip(line, v.Host, chip); ok {
				lineHTML = replaced
			}
		}
		primaryHTML += lineHTML + " "
	}
	subHTML := ""
	secondaryForCard := v.SecondaryLines
	if v.Facts == nil && len(v.Fields) > 0 {
		fieldLines := make(map[string]int, len(v.Fields))
		for _, f := range v.Fields {
			fieldLines[f.Label+": "+f.Value]++
		}
		secondaryForCard = make([]string, 0, len(v.SecondaryLines))
		for _, line := range v.SecondaryLines {
			if fieldLines[line] > 0 {
				fieldLines[line]--
				continue
			}
			secondaryForCard = append(secondaryForCard, line)
		}
	}
	if sec := strings.TrimSpace(strings.Join(secondaryForCard, " · ")); sec != "" {
		subHTML = `<div class="ar-sub" style="margin-top:10px;font-size:12.5px;font-weight:400;color:#64748B;">` + esc(sec) + `</div>`
	}
	buttonWrap := ""
	if buttons != "" {
		buttonWrap = `<table role="presentation" align="center" cellspacing="0" cellpadding="0" style="margin:18px auto 0;"><tr><td align="center">` + buttons + `</td></tr></table>`
	}
	if style == "open" {
		body = renderEmailOpen(v, opts, pre, status, logo, repeat, otp, primaryHTML, items, pills)
		return subject, p.String(), body
	}
	body = fmt.Sprintf(`<!doctype html><html><head><meta name="color-scheme" content="light dark"><style>@media (prefers-color-scheme:dark){.ar-canvas{background:%s!important}.ar-card{background:%s!important;border-color:%s!important}.ar-inner{background:%s!important;border-color:%s!important}.ar-footer{background:%s!important;border-color:%s!important;color:%s!important}.ar-title,.ar-body{color:#F8FAFC!important}.ar-sub{color:#94A3B8!important}.ar-chip,.ar-subchip{background:#1E2738!important;color:#E2E8F0!important}.ar-btn-primary{background:%s!important;color:%s!important}.ar-btn-sec{background:%s!important;border-color:%s!important;color:%s!important}.ar-otp{background:#18202E!important}.ar-item{background:#18202E!important}.ar-repeat{background:#1E2738!important;color:#CBD5E1!important;border-color:#475569!important}.ar-badge{background:%s!important;border-color:%s!important;color:%s!important}}</style></head><body class="ar-canvas" style="margin:0;padding:24px 12px;background:%s;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Arial,sans-serif;color:#111827;"><div style="display:none!important;max-height:0;overflow:hidden;opacity:0;">%s</div><table role="presentation" width="100%%" cellspacing="0" cellpadding="0"><tr><td align="center"><table class="ar-card" role="presentation" width="100%%" cellspacing="0" cellpadding="0" style="max-width:540px;background:%s;border:1px solid %s;border-radius:%s;overflow:hidden;"><tr><td style="height:4px;background:%s;"></td></tr><tr><td style="padding:10px 18px 0;text-align:right;"><span class="ar-badge" style="font-size:11px;padding:2px 8px;border-radius:10px;background:%s;border:1px solid %s;color:%s;"><span style="display:inline-block;width:5px;height:5px;border-radius:50%%;background:%s;margin-right:4px;"></span>%s</span></td></tr><tr><td style="padding:8px 20px 12px;text-align:center;">%s<h1 class="ar-title" style="font-size:%s;font-weight:700;margin:8px 0 0;color:#111827;">%s %s</h1></td></tr><tr><td style="padding:0 14px 14px;"><table class="ar-inner" role="presentation" width="100%%" cellspacing="0" cellpadding="0" style="background:%s;border:1px solid %s;border-radius:%s;overflow:hidden;"><tr><td class="ar-body" style="padding:22px 22px 20px;text-align:%s;font-size:15.5px;font-weight:600;color:#111827;">%s%s%s%s%s</td></tr><tr><td class="ar-footer" style="padding:10px 14px;text-align:center;border-top:1px solid %s;background:%s;color:%s;font-size:11.5px;">%s<div>%s</div></td></tr></table></td></tr></table></td></tr></table></body></html>`, t.DarkCanvas, t.DarkCard, t.DarkCardBorder, t.DarkInner, t.DarkInnerBorder, t.DarkFooter, t.DarkFooterBorder, t.DarkFooterText, t.DarkPrimary, t.DarkPrimaryInk, t.DarkSecondary, t.DarkSecondaryBorder, t.DarkSecondaryInk, ks.DarkBg, ks.DarkBorder, ks.DarkInk, t.Canvas, pre, t.Card, t.CardBorder, t.RadiusCard, ks.Bar, ks.Bg, ks.Border, ks.Ink, ks.Bar, status, logo, map[bool]string{true: "20px", false: "21px"}[opts.Locale == "en"], esc(compactHeadline(v)), repeat, t.Inner, t.InnerBorder, t.RadiusInner, align, otp, primaryHTML, items, subHTML, buttonWrap, t.FooterBorder, t.Footer, t.FooterText, esc(strings.Join(htmlMeta, " · ")), pills)
	return subject, p.String(), body
}

func renderEmailOpen(v ViewModel, opts Options, pre, status, logo, repeat, otp, primaryHTML, items, pills string) string {
	esc := html.EscapeString
	t := v.Theme
	ks := kindStyle(v)
	align := "center"
	if opts.Align == "left" || (opts.Align == "smart" && v.Layout == LayoutDigest) {
		align = "left"
	}
	stripFacts := buildStripFacts(v)
	factLines := make(map[string]int, len(v.Fields))
	for _, f := range v.Fields {
		factLines[f.Label+": "+f.Value]++
	}
	extraSecondary := make([]string, 0, len(v.SecondaryLines))
	for _, line := range v.SecondaryLines {
		if factLines[line] > 0 {
			factLines[line]--
			continue
		}
		extraSecondary = append(extraSecondary, line)
	}
	strip := ""
	if v.Layout != LayoutDigest && (len(stripFacts) > 0 || len(extraSecondary) > 0) {
		tables := ""
		for i, row := range packStripRows(stripFacts, 48) {
			marginTop := 0
			if i > 0 {
				marginTop = 4
			}
			cells := ""
			for _, f := range row {
				cells += fmt.Sprintf(`<td style="white-space:nowrap;text-align:center;padding:2px 8px;font-size:12.5px;line-height:1.6;color:#94A3B8;">%s: <strong class="ar-strip-val" style="color:#64748B;font-family:'SFMono-Regular',Menlo,monospace;font-size:12px;font-weight:500;white-space:nowrap;">%s</strong></td>`, esc(f.Label), esc(f.Value))
			}
			tables += fmt.Sprintf(`<table role="presentation" width="100%%" cellspacing="0" cellpadding="0" style="margin-top:%dpx;table-layout:auto;"><tr>%s</tr></table>`, marginTop, cells)
		}
		if len(extraSecondary) > 0 {
			marginTop := 0
			if len(stripFacts) > 0 {
				marginTop = 4
			}
			tables += fmt.Sprintf(`<table role="presentation" width="100%%" cellspacing="0" cellpadding="0" style="margin-top:%dpx;table-layout:auto;"><tr><td colspan="3" class="ar-sub" style="white-space:nowrap;text-align:center;padding:2px 8px;font-size:12.5px;color:#64748B;">%s</td></tr></table>`, marginTop, esc(strings.Join(extraSecondary, " · ")))
		}
		strip = fmt.Sprintf(`<div class="ar-strip" style="margin-top:28px;background:%s;border-radius:12px;padding:12px 18px;">%s</div>`, t.Footer, tables)
	}
	openOTP := otp
	if v.OTP != "" {
		openOTP = fmt.Sprintf(`<div class="ar-sub" style="font-size:12px;font-weight:600;margin-top:12px;">%s</div><div class="ar-otp" style="max-width:360px;margin:22px auto 20px;border:1px dashed %s;border-radius:14px;padding:18px 20px;text-align:center;font-size:32px;font-weight:700;font-family:ui-monospace,Menlo,monospace;letter-spacing:.24em;user-select:all;">%s</div><div class="ar-sub" style="font-size:12px;font-weight:400;margin-bottom:8px;">%s</div>`, esc(v.Locale.OTPLabel), t.Accents["verification"], esc(v.OTP), esc(v.Locale.OTPHint))
	}
	openItems := ""
	if items != "" {
		style := "text-align:left;"
		if v.Layout == LayoutDigest {
			style = "margin-top:24px;text-align:left;"
		}
		openItems = `<div style="` + style + `">` + items + `</div>`
	}
	buttons := ""
	for i, a := range v.Actions {
		cls := "ar-btn-primary"
		bg, color, border := t.Primary, t.PrimaryInk, "none"
		if i > 0 {
			cls, bg, color, border = "ar-btn-sec", t.Secondary, t.SecondaryInk, "1px solid "+t.SecondaryBorder
		}
		buttons += fmt.Sprintf(`<a class="%s" href="%s" style="display:inline-block;padding:12px 28px;border-radius:999px;background:%s;color:%s;border:%s;text-decoration:none;font-size:14px;font-weight:600;margin:4px;">%s</a>`, cls, esc(a.URL), bg, color, border, esc(a.Label))
	}
	buttonWrap := ""
	if buttons != "" {
		buttonWrap = `<table role="presentation" align="center" cellspacing="0" cellpadding="0" style="margin:28px auto 0;"><tr><td align="center">` + buttons + `</td></tr></table>`
	}
	footerMeta := ""
	if v.Host != "" || v.Time != "" {
		parts := []string{}
		if v.Host != "" {
			parts = append(parts, `Host: <code>`+esc(v.Host)+`</code>`)
		}
		if v.Time != "" {
			parts = append(parts, `Time: <code>`+esc(v.Time)+`</code>`)
		}
		footerMeta += `<div>` + strings.Join(parts, " · ") + `</div>`
	}
	if v.EventID != "" || v.Route != "" {
		parts := []string{}
		if v.EventID != "" {
			parts = append(parts, `Event ID: <code>`+esc(v.EventID)+`</code>`)
		}
		if v.Route != "" {
			parts = append(parts, `Route: `+esc(v.Route))
		}
		footerMeta += `<div>` + strings.Join(parts, " · ") + `</div>`
	}
	openPills := ""
	if pills != "" {
		openPills = `<div style="margin-bottom:10px;">` + pills + `</div>`
	}
	return fmt.Sprintf(`<!doctype html><html><head><meta name="color-scheme" content="light dark"><style>@media (prefers-color-scheme:dark){.ar-canvas{background:%s!important}.ar-card{background:%s!important;border-color:%s!important}.ar-footer{background:%s!important;border-color:%s!important;color:%s!important}.ar-title{color:#F8FAFC!important}.ar-body{color:#E2E8F0!important}.ar-sub{color:#94A3B8!important}.ar-chip{background:#1E2738!important;border-color:#334155!important;color:#E2E8F0!important}.ar-pill{background:%s!important;color:%s!important}.ar-btn-primary{background:%s!important;color:%s!important}.ar-btn-sec{background:%s!important;border-color:%s!important;color:%s!important}.ar-otp{background:#18202E!important}.ar-item{background:#18202E!important}.ar-repeat{background:#1E2738!important;color:#CBD5E1!important;border-color:#475569!important}.ar-badge{background:%s!important;border-color:%s!important;color:%s!important}.ar-strip{background:%s!important;color:#64748B!important}.ar-strip-val{color:#94A3B8!important}}</style></head><body class="ar-canvas" style="margin:0;padding:24px 12px;background:%s;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Arial,sans-serif;color:#111827;"><div style="display:none!important;max-height:0;overflow:hidden;opacity:0;">%s</div><table role="presentation" width="100%%" cellspacing="0" cellpadding="0"><tr><td align="center"><table class="ar-card" role="presentation" width="100%%" cellspacing="0" cellpadding="0" style="max-width:600px;background:%s;border:1px solid %s;border-radius:24px;overflow:hidden;box-shadow:0 4px 20px rgba(15,23,42,0.045);"><tr><td style="height:4px;background:%s;"></td></tr><tr><td style="padding:18px 26px 0;text-align:right;"><span class="ar-badge" style="font-size:11.5px;font-weight:600;padding:3px 10px;border-radius:999px;background:%s;border:1px solid %s;color:%s;"><span style="display:inline-block;width:5.5px;height:5.5px;border-radius:50%%;background:%s;margin-right:4px;"></span>%s</span></td></tr><tr><td class="ar-main" style="padding:18px 44px 36px;text-align:center;">%s<h1 class="ar-title" style="font-size:%s;font-weight:700;letter-spacing:-0.02em;line-height:1.3;margin:6px 0 0;color:#111827;">%s %s</h1>%s%s%s%s%s</td></tr><tr><td class="ar-footer" style="background:#FAFAFA;border-top:1px solid #F1F5F9;padding:20px 44px 24px;text-align:left;color:#64748B;font-size:12px;line-height:1.75;">%s%s</td></tr></table></td></tr></table></body></html>`, t.DarkCanvas, t.DarkCard, t.DarkCardBorder, "#10151F", "#1E2738", t.DarkFooterText, t.DarkFooterPill, t.DarkFooterPillInk, t.DarkPrimary, t.DarkPrimaryInk, t.DarkSecondary, t.DarkSecondaryBorder, t.DarkSecondaryInk, ks.DarkBg, ks.DarkBorder, ks.DarkInk, t.DarkFooter, t.Canvas, pre, t.Card, t.CardBorder, ks.Bar, ks.Bg, ks.Border, ks.Ink, ks.Bar, status, logo, map[bool]string{true: "24px", false: "25px"}[opts.Locale == "en"], esc(compactHeadline(v)), repeat, openOTP, func() string {
		if strings.TrimSpace(primaryHTML) == "" {
			return ""
		}
		return `<p class="ar-body" style="margin:18px 0 0;font-size:15.5px;font-weight:500;line-height:1.75;text-align:` + align + `;color:#1E293B;">` + strings.TrimSpace(primaryHTML) + `</p>`
	}(), openItems, buttonWrap, strip, openPills, footerMeta)
}

func standaloneHostChip(line, host, chip string) (string, bool) {
	lowerLine, lowerHost := strings.ToLower(line), strings.ToLower(host)
	for offset := 0; ; {
		i := strings.Index(lowerLine[offset:], lowerHost)
		if i < 0 {
			return "", false
		}
		i += offset
		end := i + len(host)
		beforeOK := i == 0
		if !beforeOK {
			before, _ := utf8.DecodeLastRuneInString(line[:i])
			beforeOK = !unicode.IsLetter(before) && !unicode.IsDigit(before)
		}
		afterOK := end == len(line)
		if !afterOK {
			after, _ := utf8.DecodeRuneInString(line[end:])
			afterOK = !unicode.IsLetter(after) && !unicode.IsDigit(after)
		}
		if beforeOK && afterOK {
			return html.EscapeString(line[:i]) + chip + html.EscapeString(line[end:]), true
		}
		offset = i + len(host)
	}
}

func RenderEmail(e model.Event) (string, string, string) {
	return RenderEmailWithOptions(e, DefaultOptions())
}
func RenderTelegram(e model.Event, opts Options) TelegramMessage {
	v := BuildViewModel(e, opts)
	icon := "🔵"
	if v.Kind == KindCritical {
		icon = "🔴"
	} else if v.Kind == KindWarning {
		icon = "🟠"
	} else if v.Kind == KindResolved {
		icon = "🟢"
	} else if v.Kind == KindVerification {
		icon = "🔑"
	}
	head := icon + " <b>" + html.EscapeString(kindLabel(v)) + " · " + html.EscapeString(v.Headline) + "</b>"
	if v.RepeatCount >= 2 {
		head += fmt.Sprintf(" · ×%d", v.RepeatCount)
	}
	lines := []string{head}
	if v.OTP != "" {
		lines = append(lines, "<b>"+html.EscapeString(v.Locale.OTPLabel)+"</b>  <code>"+html.EscapeString(v.OTP)+"</code>")
	} else {
		lines = append(lines, html.EscapeString(v.Summary))
	}
	for _, i := range v.Items {
		lines = append(lines, "• "+html.EscapeString(strings.TrimSpace(i.Title+" "+i.Detail)))
	}
	meta := []string{}
	if v.Host != "" {
		meta = append(meta, html.EscapeString(v.Host))
	}
	if v.Time != "" {
		meta = append(meta, html.EscapeString(v.Time))
	}
	for _, p := range v.Pills {
		meta = append(meta, html.EscapeString(p))
	}
	if v.EventID != "" {
		meta = append(meta, "<code>"+html.EscapeString(v.EventID)+"</code>")
	}
	lines = append(lines, "<blockquote>"+strings.Join(meta, " · ")+"</blockquote>")
	out := truncateTelegramHTML(strings.Join(lines, "\n"), 3950)
	plain := stripMarkup(out)
	buttons := [][]TelegramButton{}
	if v.OTP != "" {
		sep := ":"
		if opts.Locale == "" || strings.EqualFold(opts.Locale, "zh") {
			sep = "："
		}
		buttons = append(buttons, []TelegramButton{{Text: fmt.Sprintf("📋 %s%s%s", v.Locale.CopyButtonPrefix, sep, v.OTP), CopyText: v.OTP}})
	}
	if len(v.Actions) > 0 {
		row := []TelegramButton{}
		for _, a := range v.Actions {
			row = append(row, TelegramButton{Text: a.Label, URL: a.URL})
			if len(row) == 2 {
				break
			}
		}
		buttons = append(buttons, row)
	}
	return TelegramMessage{HTML: out, Plain: plain, InlineButtons: buttons}
}
func RenderTelegramHTML(e model.Event) string { return RenderTelegram(e, DefaultOptions()).HTML }
func RenderBarkWithOptions(e model.Event, opts Options) BarkMessage {
	v := BuildViewModel(e, opts)
	title := v.Headline
	if v.RepeatCount >= 2 {
		title += fmt.Sprintf(" (×%d)", v.RepeatCount)
	}
	icon := "🔵"
	if v.Kind == KindCritical {
		icon = "🔴"
	} else if v.Kind == KindWarning {
		icon = "🟠"
	} else if v.Kind == KindResolved {
		icon = "🟢"
	}
	body := []string{}
	if v.OTP != "" {
		body = append(body, v.Locale.OTPLabel+": "+v.OTP)
	}
	body = append(body, v.Summary)
	body = append(body, v.SecondaryLines...)
	level := "passive"
	sev := e.Severity
	if sev == "" {
		sev = e.Payload.Severity
	}
	switch sev {
	case model.SeverityCritical:
		level = "timeSensitive"
	case model.SeverityWarning:
		level = "active"
	}
	if v.OTP != "" && sev == model.SeverityInfo {
		level = "active"
	}
	b := BarkMessage{Title: icon + " " + title, Subtitle: kindLabel(v) + " · " + strings.Trim(strings.Join([]string{v.Host, v.Source}, " · "), " ·"), Body: truncateRunes(strings.Join(body, "\n"), 1500), Level: level}
	if v.OTP != "" {
		b.Copy = v.OTP
	} else if len(v.Actions) > 0 {
		b.URL = v.Actions[0].URL
	}
	return b
}
func RenderBark(e model.Event) (string, string) {
	b := RenderBarkWithOptions(e, DefaultOptions())
	v := BuildViewModel(e, DefaultOptions())
	prefix := "[INFO] "
	if v.Kind == KindCritical {
		prefix = "[CRITICAL] "
	} else if v.Kind == KindWarning {
		prefix = "[WARN] "
	} else if v.Kind == KindResolved {
		prefix = "[RESOLVED] "
	}
	return prefix + v.Headline, b.Body
}

func stripMarkup(s string) string {
	out := ""
	in := false
	for _, r := range s {
		if r == '<' {
			in = true
			continue
		}
		if r == '>' {
			in = false
			continue
		}
		if !in {
			out += string(r)
		}
	}
	return html.UnescapeString(out)
}
func truncateRunes(s string, n int) string {
	r := []rune(s)
	if len(r) > n {
		return string(r[:n])
	}
	return s
}
func truncateTelegramHTML(s string, n int) string {
	if utf8.RuneCountInString(s) <= n {
		return s
	}
	r := []rune(s)
	for cut := n; cut > 0; cut-- {
		candidate := string(r[:cut])
		if j := strings.LastIndex(candidate, "<"); j > strings.LastIndex(candidate, ">") {
			candidate = candidate[:j]
		}
		stack := []string{}
		for i := 0; i < len(candidate); {
			lt := strings.IndexByte(candidate[i:], '<')
			if lt < 0 {
				break
			}
			lt += i
			j := strings.IndexByte(candidate[lt:], '>')
			if j < 0 {
				candidate = candidate[:lt]
				break
			}
			j += lt
			tag := strings.TrimSpace(candidate[lt+1 : j])
			if strings.HasPrefix(tag, "/") {
				name := strings.TrimSpace(strings.TrimPrefix(tag, "/"))
				if len(stack) > 0 && stack[len(stack)-1] == name {
					stack = stack[:len(stack)-1]
				}
			} else if !strings.HasSuffix(tag, "/") {
				name := tag
				if k := strings.IndexAny(name, " \t"); k >= 0 {
					name = name[:k]
				}
				if name == "b" || name == "i" || name == "code" || name == "a" || name == "blockquote" {
					stack = append(stack, name)
				}
			}
			i = j + 1
		}
		closeLen := 0
		for i := len(stack) - 1; i >= 0; i-- {
			closeLen += len([]rune("</" + stack[i] + ">"))
		}
		if utf8.RuneCountInString(candidate)+closeLen <= n {
			for i := len(stack) - 1; i >= 0; i-- {
				candidate += "</" + stack[i] + ">"
			}
			return candidate
		}
	}
	return ""
}

func severityInfo(p ParsedContent) (model.Severity, string, string, string, string, string) {
	sev := p.Severity
	if sev == "" {
		sev = model.SeverityWarning
	}
	resolved := len(p.Items) > 0
	for _, i := range p.Items {
		if !strings.EqualFold(i.Title, "Recovered") {
			resolved = false
		}
	}
	if resolved {
		return model.SeverityInfo, "#16A34A", "#ECFDF5", "#15803D", "RESOLVED", "#A7F3D0"
	}
	for _, i := range p.Items {
		if i.Severity == model.SeverityCritical {
			sev = model.SeverityCritical
		}
		if i.Severity == model.SeverityWarning && sev != model.SeverityCritical {
			sev = model.SeverityWarning
		}
	}
	switch sev {
	case model.SeverityCritical:
		return sev, "#DC2626", "#FEF2F2", "#B91C1C", "CRITICAL", "#FECACA"
	case model.SeverityWarning:
		return sev, "#D97706", "#FFFBEB", "#B45309", "WARNING", "#FDE68A"
	default:
		return sev, "#2563EB", "#EFF6FF", "#1D4ED8", "INFO", "#BFDBFE"
	}
}
func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}
