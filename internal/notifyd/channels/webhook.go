package channels

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"

	"server-hub/proto"
)

// Webhook posts the raw NotifyPayload JSON to a generic HTTP endpoint.
type Webhook struct {
	name    string
	url     string
	bearer  string
	headers map[string]string
	client  *http.Client
}

func NewWebhook(name, url, bearer string, headers map[string]string, client *http.Client) *Webhook {
	if name == "" {
		name = "webhook"
	}
	if client == nil {
		client = NewHTTPClient(0)
	}
	return &Webhook{name: name, url: url, bearer: bearer, headers: headers, client: client}
}

func (w *Webhook) Name() string { return w.name }

func (w *Webhook) Send(ctx context.Context, p proto.NotifyPayload) error {
	body, err := json.Marshal(p)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, w.url, bytes.NewReader(body))
	if err != nil {
		return SanitizeHTTPError(w.name, err)
	}
	req.Header.Set("Content-Type", "application/json")
	if w.bearer != "" {
		req.Header.Set("Authorization", "Bearer "+w.bearer)
	}
	for k, v := range w.headers {
		req.Header.Set(k, v)
	}
	resp, err := w.client.Do(req)
	if err != nil {
		return SanitizeHTTPError(w.name, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("webhook %s returned HTTP %d", w.name, resp.StatusCode)
	}
	return nil
}
