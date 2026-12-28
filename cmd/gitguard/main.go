// Command gitguard runs as one of three AWS Lambda functions, picked by GITGUARD_ROLE:
// "ingest" receives GitHub webhooks and queues jobs; "scan" runs them; "alarm"
// forwards CloudWatch alarms to Slack.
package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/aws/aws-lambda-go/lambda"
	"github.com/aws/aws-sdk-go-v2/aws"
	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/sqs"
	"github.com/aws/aws-sdk-go-v2/service/ssm"
	"github.com/aws/aws-sdk-go-v2/service/ssm/types"
	"github.com/omercnet/gitguard/internal/alert"
	"github.com/omercnet/gitguard/internal/config"
	"github.com/omercnet/gitguard/internal/ingest"
	"github.com/omercnet/gitguard/internal/logging"
	"github.com/omercnet/gitguard/internal/scan"
	"github.com/palantir/go-githubapp/githubapp"
	"github.com/rs/zerolog"
	gitleakslog "github.com/zricethezav/gitleaks/v8/logging"
)

// version is set at build time.
var version = "dev"

func main() {
	log := logging.SetupLogger()
	gitleakslog.Logger = gitleakslog.Logger.Level(zerolog.WarnLevel)
	ctx := context.Background()

	awsCfg, err := awsconfig.LoadDefaultConfig(ctx)
	if err != nil {
		log.Fatal().Err(err).Msg("load AWS config")
	}
	params := ssm.NewFromConfig(awsCfg)
	getParam := func(ctx context.Context, name string) (string, error) {
		out, err := params.GetParameter(ctx, &ssm.GetParameterInput{Name: aws.String(name), WithDecryption: aws.Bool(true)})
		if err != nil {
			return "", fmt.Errorf("get parameter: %w", err)
		}
		return aws.ToString(out.Parameter.Value), nil
	}

	role := os.Getenv("GITGUARD_ROLE")
	if role == "alarm" {
		lambda.Start(forwardAlarm(getParam))
		return
	}

	cfg, err := config.Load(ctx, getParam)
	if err != nil {
		log.Fatal().Err(err).Msg("load config")
	}

	switch role {
	case "ingest":
		if cfg.QueueURL == "" {
			log.Fatal().Msg("QUEUE_URL is required")
		}
		h := &ingest.Handler{
			Secret:   []byte(cfg.WebhookSecret),
			QueueURL: cfg.QueueURL,
			SQS:      sqs.NewFromConfig(awsCfg),
			Log:      log,
		}
		lambda.Start(h.Handle)
	case "scan":
		apps := githubapp.NewClientCreator(cfg.APIURL, config.DefaultGraphQLURL, cfg.AppID, []byte(cfg.PrivateKey),
			githubapp.WithClientUserAgent("gitguard/"+version))
		s := &scan.Scanner{Apps: apps, WorkDir: filepath.Join(os.TempDir(), "gitguard"), Log: log}
		s.Alert = secretAlerts(ctx, getParam, log)
		lambda.Start(s.Handle)
	default:
		log.Fatal().Str("role", role).Msg("GITGUARD_ROLE must be ingest, scan or alarm")
	}
}

// forwardAlarm posts CloudWatch alarm changes to Slack.
func forwardAlarm(getParam config.ParamGetter) func(context.Context, alert.AlarmEvent) error {
	return func(ctx context.Context, e alert.AlarmEvent) error {
		msg := e.Message(os.Getenv("DASHBOARD_URL"))
		if msg == "" {
			return nil
		}
		hook, err := slack(ctx, getParam)
		if err != nil {
			return err
		}
		return hook.Post(ctx, msg)
	}
}

// secretAlerts returns nil without a usable webhook: scanning must work before Slack is set up.
func secretAlerts(
	ctx context.Context, getParam config.ParamGetter, log zerolog.Logger,
) func(context.Context, string) error {
	hook, err := slack(ctx, getParam)
	if err == nil {
		return hook.Post
	}
	var missing *types.ParameterNotFound
	if errors.As(err, &missing) {
		log.Warn().Msg("no Slack webhook parameter: new-secret alerts are off")
	} else {
		log.Error().Err(err).Msg("alert setup failed")
	}
	return nil
}

func slack(ctx context.Context, getParam config.ParamGetter) (alert.Slack, error) {
	url, err := getParam(ctx, os.Getenv("SLACK_WEBHOOK_URL_PARAM"))
	return alert.Slack(strings.TrimSpace(url)), err
}
