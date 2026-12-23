package channel

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"github.com/zaynlee-Z/alert-relay/internal/config"
	"github.com/zaynlee-Z/alert-relay/internal/model"
	"github.com/zaynlee-Z/alert-relay/internal/policy"
	"net/http"
	"net/url"
	"strings"
	"time"
)

func newHTTPClient(c config.ChannelConfig) *http.Client {
	return &http.Client{Timeout: c.Timeout, Transport: &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, InsecureSkipVerify: c.InsecureSkipVerify}}, CheckRedirect: func(req *http.Request, via []*http.Request) error {
		if len(via) > 0 {
			origin := via[0].URL
			if !strings.EqualFold(origin.Scheme, req.URL.Scheme) || !strings.EqualFold(origin.Host, req.URL.Host) {
				return http.ErrUseLastResponse
			}
		}
		return nil
	}}
}

func sanitizeError(err error) error {
	if err == nil {
		return nil
	}
	var ue *url.Error
	if errors.As(err, &ue) {
		u := ue.URL
		if parsed, e := url.Parse(ue.URL); e == nil {
			u = parsed.Scheme + "://" + parsed.Host
		}
		inner := sanitizeError(ue.Err)
		innerText := ""
		if inner != nil {
			innerText = strings.ReplaceAll(inner.Error(), ue.URL, u)
		}
		err = fmt.Errorf("%s %s: %s", ue.Op, u, innerText)
	}
	return fmt.Errorf("%s", model.RedactSecrets(err.Error()))
}

type DeliveryResult struct {
	Code       int
	RetryAfter time.Duration
}
type Sender interface {
	Send(context.Context, model.Event, model.Delivery) (DeliveryResult, error)
}
type SendError struct {
	Kind       policy.ErrorKind
	Code       int
	RetryAfter time.Duration
	Err        error
}

func (e *SendError) Error() string {
	if e.Err != nil {
		return e.Err.Error()
	}
	return "send failed"
}
func (e *SendError) Unwrap() error { return e.Err }
func classify(code int, retry time.Duration, err error) error {
	if err == nil {
		return nil
	}
	k := policy.ErrPermanent
	if code == 0 || policy.ClassifyHTTPStatus(code) == policy.ErrTransient {
		k = policy.ErrTransient
	}
	return &SendError{Kind: k, Code: code, RetryAfter: retry, Err: err}
}

var ErrUnsupported = errors.New("unsupported channel")

func NewSMTP(name string, c config.ChannelConfig) Sender { return NewSMTPSender(name, c) }
