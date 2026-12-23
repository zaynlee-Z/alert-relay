package render

import (
	"html"
	"net"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/zaynlee-Z/alert-relay/internal/model"
	h "golang.org/x/net/html"
)

type ExtractedHTML struct {
	Text    string
	Links   []model.ActionLink
	LogoURL string
}

const maxHTMLBytes = 128 * 1024

func hiddenNode(n *h.Node) bool {
	for _, a := range n.Attr {
		if strings.EqualFold(a.Key, "style") {
			s := strings.ToLower(strings.ReplaceAll(a.Val, " ", ""))
			if strings.Contains(s, "display:none") || strings.Contains(s, "visibility:hidden") || strings.Contains(s, "opacity:0") || strings.Contains(s, "font-size:0") {
				return true
			}
		}
		if strings.EqualFold(a.Key, "hidden") {
			return true
		}
	}
	return false
}
func skipTag(tag string) bool {
	switch strings.ToLower(tag) {
	case "script", "style", "noscript", "head", "title", "svg":
		return true
	}
	return false
}
func cleanLabel(s string) string {
	s = html.UnescapeString(strings.Join(strings.Fields(s), " "))
	return strings.TrimSpace(s)
}
func safeURL(raw string, allowHTTP bool) (*url.URL, bool) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.User != nil || u.Host == "" {
		return nil, false
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "https" && (!allowHTTP || scheme != "http") {
		return nil, false
	}
	host := strings.ToLower(u.Hostname())
	if host == "localhost" || host == "127.0.0.1" || host == "::1" || host == "" {
		return nil, false
	}
	return u, true
}

func safePublicHTTPSURL(raw string) (*url.URL, bool) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || strings.ToLower(u.Scheme) != "https" || u.User != nil || u.Hostname() == "" {
		return nil, false
	}
	host := strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
	if ip := net.ParseIP(host); ip != nil {
		if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsUnspecified() || ip.IsMulticast() {
			return nil, false
		}
	} else {
		if !strings.Contains(host, ".") {
			return nil, false
		}
		for _, suffix := range []string{".local", ".internal", ".localhost", ".lan", ".home.arpa"} {
			if strings.HasSuffix(host, suffix) {
				return nil, false
			}
		}
	}
	return u, true
}
func noisyURL(u *url.URL, label string) bool {
	s := strings.ToLower(u.String() + " " + label)
	for _, x := range []string{"unsubscribe", "opt-out", "optout", "preferences", "privacy", "terms", "cookies", "pixel", "tracking", "beacon", "open.gif", "1x1"} {
		if strings.Contains(s, x) {
			return true
		}
	}
	host := strings.ToLower(u.Hostname())
	for _, x := range []string{"facebook.com", "twitter.com", "x.com", "linkedin.com", "instagram.com", "tiktok.com"} {
		if strings.HasSuffix(host, x) {
			return true
		}
	}
	return false
}
func ExtractFromHTML(raw string) ExtractedHTML {
	raw = truncateUTF8(raw, maxHTMLBytes)
	doc, err := h.Parse(strings.NewReader(raw))
	if err != nil {
		return ExtractedHTML{}
	}
	var text strings.Builder
	var links []model.ActionLink
	seen := map[string]bool{}
	bestLogo := ""
	logoScore := -1
	nodes := 0
	var walk func(*h.Node, int, bool)
	walk = func(n *h.Node, depth int, blocked bool) {
		if n == nil || depth > 64 || nodes >= 4000 {
			return
		}
		nodes++
		tag := ""
		if n.Type == h.ElementNode {
			tag = n.Data
			if skipTag(tag) {
				return
			}
			blocked = blocked || hiddenNode(n)
		}
		if n.Type == h.TextNode && !blocked {
			v := cleanLabel(n.Data)
			if v != "" {
				if text.Len() > 0 && !strings.HasSuffix(text.String(), "\n") {
					text.WriteByte(' ')
				}
				text.WriteString(v)
			}
		}
		if n.Type == h.ElementNode && !blocked && tag == "a" {
			var href string
			for _, a := range n.Attr {
				if strings.EqualFold(a.Key, "href") {
					href = a.Val
				}
			}
			if u, ok := safeURL(href, true); ok {
				label := cleanLabel(nodeText(n))
				if label == "" {
					label = u.Host
				}
				if strings.HasPrefix(strings.ToLower(u.Hostname()), "xn--") {
					label = u.Hostname()
				}
				if !noisyURL(u, label) && !seen[u.String()] {
					seen[u.String()] = true
					links = append(links, model.ActionLink{Label: label, URL: u.String()})
				}
			}
		}
		if n.Type == h.ElementNode && !blocked && tag == "img" {
			var src, alt, cls, w, hh string
			for _, a := range n.Attr {
				switch strings.ToLower(a.Key) {
				case "src":
					src = a.Val
				case "alt":
					alt = a.Val
				case "class":
					cls = a.Val
				case "width":
					w = a.Val
				case "height":
					hh = a.Val
				}
			}
			wi, _ := strconv.Atoi(strings.TrimSuffix(strings.TrimSpace(w), "px"))
			hi, _ := strconv.Atoi(strings.TrimSuffix(strings.TrimSpace(hh), "px"))
			if u, ok := safePublicHTTPSURL(src); ok && !noisyURL(u, "") && (wi == 0 || wi > 2) && (hi == 0 || hi > 2) {
				score := 0
				meta := strings.ToLower(src + " " + alt + " " + cls)
				if strings.Contains(meta, "logo") || strings.Contains(meta, "brand") {
					score += 5
				}
				if score == 0 {
					score = 1
				}
				if score > logoScore {
					logoScore = score
					bestLogo = u.String()
				}
			}
		}
		for c := n.FirstChild; c != nil; c = c.NextSibling {
			walk(c, depth+1, blocked)
		}
		if !blocked && n.Type == h.ElementNode && isBreak(tag) && text.Len() > 0 {
			text.WriteByte('\n')
		}
	}
	walk(doc, 0, false)
	cleaned := regexp.MustCompile(`\n{3,}`).ReplaceAllString(text.String(), "\n\n")
	return ExtractedHTML{Text: strings.TrimSpace(cleaned), Links: links, LogoURL: bestLogo}
}
func nodeText(n *h.Node) string {
	var b strings.Builder
	var f func(*h.Node)
	f = func(x *h.Node) {
		if x.Type == h.TextNode {
			b.WriteString(x.Data)
		}
		for c := x.FirstChild; c != nil; c = c.NextSibling {
			f(c)
		}
	}
	f(n)
	return b.String()
}
func isBreak(tag string) bool {
	switch strings.ToLower(tag) {
	case "p", "br", "div", "li", "tr", "h1", "h2", "h3", "h4", "h5", "h6":
		return true
	}
	return false
}

func SanitizeHTML(raw string) string {
	raw = truncateUTF8(raw, maxHTMLBytes)
	doc, err := h.Parse(strings.NewReader(raw))
	if err != nil {
		return ""
	}
	var b strings.Builder
	nodes := 0
	var write func(*h.Node, int, int)
	write = func(n *h.Node, d int, reserve int) {
		if n == nil || d > 64 || nodes >= 4000 {
			return
		}
		nodes++
		if n.Type == h.TextNode {
			writeEscapedText(&b, n.Data, maxHTMLBytes-reserve)
			return
		}
		if n.Type != h.ElementNode {
			for c := n.FirstChild; c != nil; c = c.NextSibling {
				write(c, d+1, reserve)
			}
			return
		}
		tag := strings.ToLower(n.Data)
		switch tag {
		case "script", "iframe", "object", "embed", "form", "base", "meta", "style", "svg":
			return
		}
		attrs := strings.Builder{}
		for _, a := range n.Attr {
			k := strings.ToLower(a.Key)
			if strings.HasPrefix(k, "on") || k == "style" {
				continue
			}
			if k == "href" || k == "src" {
				u, ok := safeURL(a.Val, true)
				if !ok {
					continue
				}
				a.Val = u.String()
			}
			attrs.WriteByte(' ')
			attrs.WriteString(k)
			attrs.WriteString(`="`)
			attrs.WriteString(html.EscapeString(a.Val))
			attrs.WriteByte('"')
		}
		opening := "<" + tag + attrs.String() + ">"
		closing := ""
		switch tag {
		case "br", "hr", "img", "input", "link", "meta":
		default:
			closing = "</" + tag + ">"
		}
		if b.Len()+len(opening)+len(closing) > maxHTMLBytes-reserve {
			return
		}
		b.WriteString(opening)
		for c := n.FirstChild; c != nil; c = c.NextSibling {
			write(c, d+1, reserve+len(closing))
		}
		if closing != "" && b.Len()+len(closing) <= maxHTMLBytes-reserve {
			b.WriteString(closing)
		}
	}
	write(doc, 0, 0)
	return b.String()
}

func truncateUTF8(raw string, max int) string {
	if len(raw) <= max {
		return raw
	}
	raw = raw[:max]
	for len(raw) > 0 && !utf8.RuneStart(raw[len(raw)-1]) {
		raw = raw[:len(raw)-1]
	}
	return raw
}

func writeEscapedText(b *strings.Builder, raw string, limit int) {
	for _, r := range raw {
		escaped := html.EscapeString(string(r))
		if b.Len()+len(escaped) > limit {
			return
		}
		b.WriteString(escaped)
	}
}

func lower(s string) string   { return strings.ToLower(strings.TrimSpace(s)) }
func isASCIIWord(r rune) bool { return unicode.IsLetter(r) || unicode.IsDigit(r) }
