package alert

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestPostErrorsNeverContainTheWebhookURL(t *testing.T) {
	const hookPath = "/services/T0/B0/s3cr3t"
	rejecting := httptest.NewServer(http.NotFoundHandler())
	t.Cleanup(rejecting.Close)
	closed := httptest.NewServer(nil)
	closed.Close()

	for name, base := range map[string]string{
		"rejected": rejecting.URL, "unreachable": closed.URL, "malformed": "http://bad host\n",
	} {
		t.Run(name, func(t *testing.T) {
			err := Slack(base+hookPath).Post(t.Context(), "hi")
			require.Error(t, err)
			assert.NotContains(t, err.Error(), "s3cr3t")
		})
	}
}

func TestPostSendsText(t *testing.T) {
	var got map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(b, &got)
	}))
	t.Cleanup(srv.Close)
	require.NoError(t, Slack(srv.URL).Post(t.Context(), "hello"))
	assert.Equal(t, "hello", got["text"])
}

func TestAlarmMessage(t *testing.T) {
	for _, tc := range []struct{ from, to, want string }{
		{"OK", "ALARM", ":warning: *GitGuard:* age &gt; 2h\n<https://dash|Open the dashboard>"},
		{"ALARM", "OK", ":white_check_mark: *GitGuard, resolved:* age &gt; 2h\n<https://dash|Open the dashboard>"},
		{"INSUFFICIENT_DATA", "OK", ""}, // every deploy of a new alarm
		{"OK", "INSUFFICIENT_DATA", ""},
	} {
		t.Run(tc.from+" to "+tc.to, func(t *testing.T) {
			var e AlarmEvent
			require.NoError(t, json.Unmarshal([]byte(`{"source":"aws.cloudwatch","alarmData":{"alarmName":"x",
				"state":{"value":"`+tc.to+`"},"previousState":{"value":"`+tc.from+`"},
				"configuration":{"description":"age > 2h"}}}`), &e))
			assert.Equal(t, tc.want, e.Message("https://dash"))
		})
	}
}
