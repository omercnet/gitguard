package config

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestLoadPrefersParameterOverEnv(t *testing.T) {
	t.Setenv("GITHUB_APP_ID", "42")
	t.Setenv("GITHUB_PRIVATE_KEY", "env-key")
	t.Setenv("GITHUB_PRIVATE_KEY_PARAM", "/gitguard/key")
	t.Setenv("GITHUB_WEBHOOK_SECRET", "env-secret")
	t.Setenv("GITHUB_API_URL", "") // GitHub Actions sets this

	cfg, err := Load(context.Background(), func(_ context.Context, name string) (string, error) {
		return "param:" + name, nil
	})
	require.NoError(t, err)
	assert.Equal(t, int64(42), cfg.AppID)
	assert.Equal(t, "param:/gitguard/key", cfg.PrivateKey)
	assert.Equal(t, "env-secret", cfg.WebhookSecret)
	assert.Equal(t, DefaultAPIURL, cfg.APIURL)
}

func TestLoadFailsWhenParameterUnreadable(t *testing.T) {
	t.Setenv("GITHUB_APP_ID", "42")
	t.Setenv("GITHUB_PRIVATE_KEY_PARAM", "/gitguard/key")
	t.Setenv("GITHUB_WEBHOOK_SECRET", "s")

	_, err := Load(context.Background(), func(context.Context, string) (string, error) {
		return "", errors.New("denied")
	})
	require.Error(t, err)
}

func TestLoadRequiresAppID(t *testing.T) {
	t.Setenv("GITHUB_APP_ID", "")
	_, err := Load(context.Background(), nil)
	require.Error(t, err)
}
