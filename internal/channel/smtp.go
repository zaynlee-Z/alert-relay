package channel

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"fmt"
	"github.com/emersion/go-sasl"
	smtp "github.com/emersion/go-smtp"
	"github.com/zaynlee-Z/alert-relay/internal/config"
	"github.com/zaynlee-Z/alert-relay/internal/model"
	"github.com/zaynlee-Z/alert-relay/internal/policy"
	"github.com/zaynlee-Z/alert-relay/internal/render"
	"mime"
	"net"
	"net/mail"
	"strconv"
	"strings"
	"time"
)

type SMTPSender struct {
	Name       string
	Config     config.ChannelConfig
	Domain     string
	RenderOpts render.Options
}

func NewSMTPSender(name string, c config.ChannelConfig) *SMTPSender {
	return &SMTPSender{Name: name, Config: c}
}
func (s *SMTPSender) Send(ctx context.Context, e model.Event, d model.Delivery) (DeliveryResult, error) {
	c := s.Config
	host := c.Host
	if host == "" {
		host = "localhost"
	}
	port := c.Port
	if port == 0 {
		port = 25
	}
	addr := net.JoinHostPort(host, strconv.Itoa(port))
	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12, ServerName: host, InsecureSkipVerify: c.InsecureSkipVerify}
	var cl *smtp.Client
	var err error
	timeout := c.Timeout
	if timeout <= 0 {
		timeout = 15 * time.Second
	}
	deadline := time.Now().Add(timeout)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	dialer := net.Dialer{Timeout: timeout}
	conn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return DeliveryResult{}, classifySMTP(err)
	}
	if err = conn.SetDeadline(deadline); err != nil {
		_ = conn.Close()
		return DeliveryResult{}, classifySMTP(err)
	}
	closeOnCancel := make(chan struct{})
	defer close(closeOnCancel)
	go func() {
		select {
		case <-ctx.Done():
			_ = conn.Close()
		case <-closeOnCancel:
		}
	}()
	switch strings.ToLower(c.TLSMode) {
	case "ssl":
		cl = smtp.NewClient(tls.Client(conn, tlsCfg))
	case "starttls":
		cl, err = smtp.NewClientStartTLS(conn, tlsCfg)
	default:
		if !c.AllowInsecurePlaintext {
			return DeliveryResult{}, &SendError{Kind: policy.ErrPermanent, Err: fmt.Errorf("plaintext SMTP disabled")}
		}
		cl = smtp.NewClient(conn)
	}
	if err != nil {
		return DeliveryResult{}, classifySMTP(err)
	}
	defer cl.Close()
	if c.Username != "" {
		if err = cl.Auth(sasl.NewPlainClient("", c.Username, c.Password)); err != nil {
			return DeliveryResult{}, classifySMTP(err)
		}
	}
	from := sanitizeAddr(c.From)
	if from == "" {
		from = "alert-relay@" + host
	}
	tos := make([]string, 0, len(c.To))
	for _, to := range c.To {
		if a := sanitizeAddr(to); a != "" {
			tos = append(tos, a)
		}
	}
	if len(tos) == 0 {
		return DeliveryResult{}, &SendError{Kind: policy.ErrPermanent, Err: fmt.Errorf("no recipients")}
	}
	subjectText, plainText, htmlBody := render.RenderEmailWithOptions(e, s.renderOpts())
	subject := mime.QEncoding.Encode("UTF-8", model.SanitizeHeader(subjectText))
	cleanPart := func(v string) string {
		v = model.SanitizeHeader(v)
		v = strings.Map(func(r rune) rune {
			if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '.' || r == '-' || r == '_' {
				return r
			}
			return '-'
		}, v)
		if v == "" {
			return "channel"
		}
		return v
	}
	mid := fmt.Sprintf("<%s.%s@%s>", cleanPart(e.EventID), cleanPart(s.Name), cleanPart(host))
	boundary := "alert-relay-" + cleanPart(e.EventID)
	msg := fmt.Sprintf("From: %s\r\nTo: %s\r\nSubject: %s\r\nDate: %s\r\nMessage-ID: %s\r\nMIME-Version: 1.0\r\nContent-Type: multipart/alternative; boundary=\"%s\"\r\n\r\n--%s\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: base64\r\n\r\n%s\r\n--%s\r\nContent-Type: text/html; charset=utf-8\r\nContent-Transfer-Encoding: base64\r\n\r\n%s\r\n--%s--\r\n", from, strings.Join(tos, ", "), subject, time.Now().UTC().Format(time.RFC1123Z), mid, boundary, boundary, wrapBase64([]byte(plainText)), boundary, wrapBase64([]byte(htmlBody)), boundary)
	if err = cl.SendMail(from, tos, bytes.NewBufferString(msg)); err != nil {
		return DeliveryResult{}, classifySMTP(err)
	}
	return DeliveryResult{Code: 250}, nil
}

func (s *SMTPSender) renderOpts() render.Options {
	if s.RenderOpts == (render.Options{}) {
		return render.DefaultOptions()
	}
	return s.RenderOpts
}

func wrapBase64(b []byte) string {
	encoded := base64.StdEncoding.EncodeToString(b)
	var out strings.Builder
	for len(encoded) > 76 {
		out.WriteString(encoded[:76])
		out.WriteString("\r\n")
		encoded = encoded[76:]
	}
	out.WriteString(encoded)
	return out.String()
}
func sanitizeAddr(v string) string {
	v = model.SanitizeHeader(strings.TrimSpace(v))
	if a, e := mail.ParseAddress(v); e == nil {
		return a.Address
	}
	return v
}
func classifySMTP(err error) error {
	code := 0
	if se, ok := err.(*smtp.SMTPError); ok {
		code = se.Code
	}
	kind := policy.ClassifySMTPCode(code)
	if code == 0 {
		kind = policy.ErrTransient
	}
	return &SendError{Kind: kind, Code: code, Err: err}
}
