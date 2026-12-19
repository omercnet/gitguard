// Command gitguard runs as one of two AWS Lambda functions, picked by GITGUARD_ROLE:
// "ingest" receives GitHub webhooks and queues jobs; "scan" runs them.
package main

import (
	"context"
	"fmt"
	"os"
	"path/filepath"

	"github.com/aws/aws-lambda-go/lambda"
	"github.com/aws/aws-sdk-go-v2/aws"
	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/sqs"
	"github.com/aws/aws-sdk-go-v2/service/ssm"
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
	cfg, err := config.Load(ctx, func(ctx context.Context, name string) (string, error) {
		out, err := params.GetParameter(ctx, &ssm.GetParameterInput{Name: aws.String(name), WithDecryption: aws.Bool(true)})
		if err != nil {
			return "", fmt.Errorf("get parameter: %w", err)
		}
		return aws.ToString(out.Parameter.Value), nil
	})
	if err != nil {
		log.Fatal().Err(err).Msg("load config")
	}

	switch role := os.Getenv("GITGUARD_ROLE"); role {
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
		lambda.Start(s.Handle)
	default:
		log.Fatal().Str("role", role).Msg("GITGUARD_ROLE must be ingest or scan")
	}
}
