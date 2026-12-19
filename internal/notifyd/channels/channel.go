package channels

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"time"

	"server-hub/proto"
)

// SanitizeHTTPError strips request URLs (which may contain bot tokens or webhook secrets)
// from upstream HTTP/transport errors before returning or logging them.
func SanitizeHTTPError(channelName string, err error) error {
	if err == nil {
		return nil
	}
	var ue *url.Error
	if errors.As(err, &ue) {
		op := ue.Op
		if op == "" {
			op = "request"
		}
		return fmt.Errorf("%s %s failed: %v", channelName, op, ue.Err)
	}
	return fmt.Errorf("%s request failed", channelName)
}

// Channel delivers a standardized alert payload to an upstream messaging service.
type Channel interface {
	Name() string
	Send(ctx context.Context, p proto.NotifyPayload) error
}

// NewHTTPClient returns a hardened HTTP client with redirects disabled.
func NewHTTPClient(timeout time.Duration) *http.Client {
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	return &http.Client{
		Timeout: timeout,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return errors.New("redirects disabled")
		},
	}
}

func formatText(p proto.NotifyPayload) string {
	icon := "[INFO]"
	if p.Status == "resolved" {
		icon = "[RESOLVED]"
	} else if p.Severity == "critical" {
		icon = "[CRITICAL]"
	} else if p.Severity == "warn" {
		icon = "[WARN]"
	}
	return fmt.Sprintf("%s %s\nSource: %s\n%s", icon, p.Title, p.Source, p.Message)
}
