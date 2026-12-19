// Package config loads GitGuard settings from the environment.
package config

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strconv"
)

const (
	DefaultAPIURL     = "https://api.github.com/"
	DefaultGraphQLURL = "https://api.github.com/graphql"
)

// Config holds the settings shared by the ingest and scan roles.
type Config struct {
	AppID         int64
	PrivateKey    string
	WebhookSecret string
	APIURL        string
	QueueURL      string
}

// ParamGetter fetches a secret by name, e.g. from SSM Parameter Store.
type ParamGetter func(ctx context.Context, name string) (string, error)

// Load reads the configuration. Each secret NAME is read from the parameter
// named by NAME_PARAM when set (production), otherwise from NAME (local runs).
func Load(ctx context.Context, getParam ParamGetter) (*Config, error) {
	cfg := &Config{
		APIURL:   envOr("GITHUB_API_URL", DefaultAPIURL),
		QueueURL: os.Getenv("QUEUE_URL"),
	}

	appID, err := strconv.ParseInt(os.Getenv("GITHUB_APP_ID"), 10, 64)
	if err != nil || appID == 0 {
		return nil, errors.New("GITHUB_APP_ID is required")
	}
	cfg.AppID = appID

	if cfg.PrivateKey, err = secret(ctx, getParam, "GITHUB_PRIVATE_KEY"); err != nil {
		return nil, err
	}
	if cfg.WebhookSecret, err = secret(ctx, getParam, "GITHUB_WEBHOOK_SECRET"); err != nil {
		return nil, err
	}
	return cfg, nil
}

func secret(ctx context.Context, getParam ParamGetter, name string) (string, error) {
	if param := os.Getenv(name + "_PARAM"); param != "" {
		v, err := getParam(ctx, param)
		if err != nil {
			return "", fmt.Errorf("read %s from parameter %s: %w", name, param, err)
		}
		return v, nil
	}
	if v := os.Getenv(name); v != "" {
		return v, nil
	}
	return "", fmt.Errorf("%s or %s_PARAM is required", name, name)
}

func envOr(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}
