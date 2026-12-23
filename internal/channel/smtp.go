package channel

import (
	"bytes"
	"context"
	"crypto/tls"
	"fmt"
	"github.com/emersion/go-sasl"
	smtp "github.com/emersion/go-smtp"
	"github.com/zaynlee-Z/alert-relay/internal/config"
	"github.com/zaynlee-Z/alert-relay/internal/model"
	"github.com/zaynlee-Z/alert-relay/internal/policy"
	"mime"
	"net"
	"net/mail"
	"strconv"
	"strings"
	"time"
)

type SMTPSender struct {
	Name   string
	Config config.ChannelConfig
	Domain string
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
	switch strings.ToLower(c.TLSMode) {
	case "ssl":
		cl, err = smtp.DialTLS(addr, tlsCfg)
	case "starttls":
		cl, err = smtp.DialStartTLS(addr, tlsCfg)
	default:
		if !c.AllowInsecurePlaintext {
			return DeliveryResult{}, &SendError{Kind: policy.ErrPermanent, Err: fmt.Errorf("plaintext SMTP disabled")}
		}
		cl, err = smtp.Dial(addr)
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
	subject := mime.QEncoding.Encode("UTF-8", model.SanitizeHeader(e.Payload.Title))
	mid := fmt.Sprintf("<%s.%s@%s>", e.EventID, s.Name, host)
	msg := fmt.Sprintf("From: %s\r\nTo: %s\r\nSubject: %s\r\nDate: %s\r\nMessage-ID: %s\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n%s\r\n", from, strings.Join(tos, ", "), subject, time.Now().UTC().Format(time.RFC1123Z), mid, e.Payload.Body)
	if err = cl.SendMail(from, tos, bytes.NewBufferString(msg)); err != nil {
		return DeliveryResult{}, classifySMTP(err)
	}
	return DeliveryResult{Code: 250}, nil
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
