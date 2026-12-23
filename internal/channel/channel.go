package channel

import (
	"context"
	"errors"
	"github.com/zaynlee-Z/alert-relay/internal/config"
	"github.com/zaynlee-Z/alert-relay/internal/model"
	"github.com/zaynlee-Z/alert-relay/internal/policy"
	"time"
)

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
