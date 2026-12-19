package channels

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"

	"server-hub/proto"
)

// DingTalk sends markdown alerts to a DingTalk robot webhook.
type DingTalk struct {
	webhookURL string
	client     *http.Client
}

func NewDingTalk(webhookURL string, client *http.Client) *DingTalk {
	if client == nil {
		client = NewHTTPClient(0)
	}
	return &DingTalk{webhookURL: webhookURL, client: client}
}

func (d *DingTalk) Name() string { return "dingtalk" }

func (d *DingTalk) Send(ctx context.Context, p proto.NotifyPayload) error {
	body, err := json.Marshal(map[string]any{
		"msgtype": "markdown",
		"markdown": map[string]string{
			"title": p.Title,
			"text":  formatText(p),
		},
	})
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, d.webhookURL, bytes.NewReader(body))
	if err != nil {
		return SanitizeHTTPError("dingtalk", err)
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := d.client.Do(req)
	if err != nil {
		return SanitizeHTTPError("dingtalk", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("dingtalk returned HTTP %d", resp.StatusCode)
	}
	return nil
}
