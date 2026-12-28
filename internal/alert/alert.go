// Package alert posts GitGuard alerts to a Slack incoming webhook.
package alert

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// Slack is an incoming webhook URL. The URL is a secret: anyone who has it can post.
type Slack string

// Post sends one mrkdwn message. Errors never contain the webhook URL.
func (s Slack) Post(ctx context.Context, text string) error {
	body, err := json.Marshal(map[string]any{"text": text, "unfurl_links": false})
	if err != nil {
		return fmt.Errorf("encode Slack message: %w", err)
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, string(s), bytes.NewReader(body))
	if err != nil {
		return errors.New("invalid Slack webhook URL")
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err // url.Error prints the URL
		}
		return fmt.Errorf("post to Slack: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("post to Slack: status %d", resp.StatusCode)
	}
	return nil
}

var escaper = strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;")

// Escape makes text safe to embed in a message, so it cannot add links or mentions.
func Escape(s string) string { return escaper.Replace(s) }

// AlarmEvent is what CloudWatch sends when an alarm invokes a Lambda function.
type AlarmEvent struct {
	AlarmData struct {
		State         alarmState `json:"state"`
		PreviousState alarmState `json:"previousState"`
		Configuration struct {
			Description string `json:"description"`
		} `json:"configuration"`
	} `json:"alarmData"`
}

type alarmState struct {
	Value string `json:"value"`
}

// Message describes the state change, or is empty when there is nothing to say:
// a new alarm also reports OK when it gets its first data.
func (e AlarmEvent) Message(dashboardURL string) string {
	d := e.AlarmData
	link := "\n<" + dashboardURL + "|Open the dashboard>"
	switch {
	case d.State.Value == "ALARM":
		return ":warning: *GitGuard:* " + Escape(d.Configuration.Description) + link
	case d.State.Value == "OK" && d.PreviousState.Value == "ALARM":
		return ":white_check_mark: *GitGuard, resolved:* " + Escape(d.Configuration.Description) + link
	}
	return ""
}
