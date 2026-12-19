package channels

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"

	"server-hub/proto"
)

// WeCom sends markdown alerts to an Enterprise WeChat (企业微信) robot webhook.
type WeCom struct {
	webhookURL string
	client     *http.Client
}

func NewWeCom(webhookURL string, client *http.Client) *WeCom {
	if client == nil {
		client = NewHTTPClient(0)
	}
	return &WeCom{webhookURL: webhookURL, client: client}
}

func (wc *WeCom) Name() string { return "wecom" }

func (wc *WeCom) Send(ctx context.Context, p proto.NotifyPayload) error {
	body, err := json.Marshal(map[string]any{
		"msgtype": "markdown",
		"markdown": map[string]string{
			"content": formatText(p),
		},
	})
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, wc.webhookURL, bytes.NewReader(body))
	if err != nil {
		return SanitizeHTTPError("wecom", err)
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := wc.client.Do(req)
	if err != nil {
		return SanitizeHTTPError("wecom", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("wecom returned HTTP %d", resp.StatusCode)
	}
	return nil
}
