package channels

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"

	"server-hub/proto"
)

// Feishu sends alerts to a Feishu/Lark custom bot webhook.
type Feishu struct {
	webhookURL string
	client     *http.Client
}

func NewFeishu(webhookURL string, client *http.Client) *Feishu {
	if client == nil {
		client = NewHTTPClient(0)
	}
	return &Feishu{webhookURL: webhookURL, client: client}
}

func (f *Feishu) Name() string { return "feishu" }

func (f *Feishu) Send(ctx context.Context, p proto.NotifyPayload) error {
	body, err := json.Marshal(map[string]any{
		"msg_type": "text",
		"content": map[string]string{
			"text": formatText(p),
		},
	})
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, f.webhookURL, bytes.NewReader(body))
	if err != nil {
		return SanitizeHTTPError("feishu", err)
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := f.client.Do(req)
	if err != nil {
		return SanitizeHTTPError("feishu", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("feishu returned HTTP %d", resp.StatusCode)
	}
	return nil
}
