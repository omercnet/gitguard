// Command infra is the AWS CDK app that deploys GitGuard.
//
//	cdk deploy -c appId=<GitHub App ID>
//
// Before the first deploy, create two SecureString parameters:
// <paramPrefix>/private-key (the App's PEM key) and <paramPrefix>/webhook-secret.
// Slack alerts start once <paramPrefix>/slack-webhook-url exists too.
package main

import (
	"os"

	"github.com/aws/aws-cdk-go/awscdk/v2"
	"github.com/aws/aws-cdk-go/awscdk/v2/awsecrassets"
	"github.com/aws/aws-cdk-go/awscdk/v2/awsiam"
	"github.com/aws/aws-cdk-go/awscdk/v2/awskms"
	"github.com/aws/aws-cdk-go/awscdk/v2/awslambda"
	"github.com/aws/aws-cdk-go/awscdk/v2/awslambdaeventsources"
	"github.com/aws/aws-cdk-go/awscdk/v2/awslogs"
	"github.com/aws/aws-cdk-go/awscdk/v2/awssqs"
	"github.com/aws/constructs-go/constructs/v10"
	"github.com/aws/jsii-runtime-go"
)

func main() {
	defer jsii.Close()
	app := awscdk.NewApp(nil)
	NewStack(app, "GitGuard", &awscdk.StackProps{
		Env: &awscdk.Environment{
			Account: jsii.String(os.Getenv("CDK_DEFAULT_ACCOUNT")),
			Region:  jsii.String(os.Getenv("CDK_DEFAULT_REGION")),
		},
	})
	app.Synth(nil)
}

// NewStack defines the webhook ingest function, the job queue and the scan function.
func NewStack(scope constructs.Construct, id string, props *awscdk.StackProps) awscdk.Stack {
	stack := awscdk.NewStack(scope, &id, props)

	appID := contextValue(stack, "appId", "")
	if appID == "" {
		panic("missing context: -c appId=<GitHub App ID>")
	}
	prefix := contextValue(stack, "paramPrefix", "/gitguard")

	dlq := awssqs.NewQueue(stack, jsii.String("DeadLetters"), &awssqs.QueueProps{
		Fifo:            jsii.Bool(true),
		RetentionPeriod: awscdk.Duration_Days(jsii.Number(14)),
		Encryption:      awssqs.QueueEncryption_SQS_MANAGED,
	})
	// FIFO: dedupes webhook redeliveries and runs one job per repo at a time.
	queue := awssqs.NewQueue(stack, jsii.String("Jobs"), &awssqs.QueueProps{
		Fifo:              jsii.Bool(true),
		VisibilityTimeout: awscdk.Duration_Minutes(jsii.Number(16)), // > scan timeout
		Encryption:        awssqs.QueueEncryption_SQS_MANAGED,
		DeadLetterQueue:   &awssqs.DeadLetterQueue{Queue: dlq, MaxReceiveCount: jsii.Number(3)},
	})

	code := awslambda.DockerImageCode_FromImageAsset(jsii.String(".."), &awslambda.AssetImageCodeProps{
		Platform: awsecrassets.Platform_LINUX_ARM64(),
		// The build context is the repo root, which contains this app's own
		// cdk.out; without this the asset copies itself recursively.
		Exclude: jsii.Strings("infra", ".git", ".scratch"),
	})
	envFor := func(role string) *map[string]*string {
		return &map[string]*string{
			"GITGUARD_ROLE":               jsii.String(role),
			"GITHUB_APP_ID":               jsii.String(appID),
			"GITHUB_PRIVATE_KEY_PARAM":    jsii.String(prefix + "/private-key"),
			"GITHUB_WEBHOOK_SECRET_PARAM": jsii.String(prefix + "/webhook-secret"),
			"QUEUE_URL":                   queue.QueueUrl(),
			"SLACK_WEBHOOK_URL_PARAM":     jsii.String(prefix + "/slack-webhook-url"),
		}
	}
	// Control Tower (CT.CLOUDWATCH.PR.3) requires log groups encrypted with a customer managed key.
	logKey := awskms.NewKey(stack, jsii.String("LogKey"), &awskms.KeyProps{
		EnableKeyRotation: jsii.Bool(true),
		RemovalPolicy:     awscdk.RemovalPolicy_DESTROY,
	})
	logKey.AddToResourcePolicy(awsiam.NewPolicyStatement(&awsiam.PolicyStatementProps{
		Principals: &[]awsiam.IPrincipal{awsiam.NewServicePrincipal(jsii.String("logs."+*stack.Region()+".amazonaws.com"), nil)},
		Actions:    jsii.Strings("kms:Encrypt*", "kms:Decrypt*", "kms:ReEncrypt*", "kms:GenerateDataKey*", "kms:Describe*"),
		Resources:  jsii.Strings("*"),
		Conditions: &map[string]any{"ArnLike": map[string]any{
			"kms:EncryptionContext:aws:logs:arn": *stack.FormatArn(&awscdk.ArnComponents{
				Service: jsii.String("logs"), Resource: jsii.String("log-group"), ResourceName: jsii.String("*"),
				ArnFormat: awscdk.ArnFormat_COLON_RESOURCE_NAME,
			}),
		}},
	}), nil)
	logs := func(name string) awslogs.ILogGroup {
		return awslogs.NewLogGroup(stack, jsii.String(name+"Logs"), &awslogs.LogGroupProps{
			Retention:     awslogs.RetentionDays_TWO_WEEKS,
			RemovalPolicy: awscdk.RemovalPolicy_DESTROY,
			EncryptionKey: logKey,
		})
	}

	ingest := awslambda.NewDockerImageFunction(stack, jsii.String("Ingest"), &awslambda.DockerImageFunctionProps{
		Code:         code,
		Architecture: awslambda.Architecture_ARM_64(),
		MemorySize:   jsii.Number(256),
		Timeout:      awscdk.Duration_Seconds(jsii.Number(10)),
		Environment:  envFor("ingest"),
		LogGroup:     logs("Ingest"),
	})
	queue.GrantSendMessages(ingest)
	// Public URL: GitHub cannot sign AWS requests. The handler checks the
	// webhook HMAC signature before doing anything.
	url := ingest.AddFunctionUrl(&awslambda.FunctionUrlOptions{AuthType: awslambda.FunctionUrlAuthType_NONE})

	scan := awslambda.NewDockerImageFunction(stack, jsii.String("Scan"), &awslambda.DockerImageFunctionProps{
		Code:                 code,
		Architecture:         awslambda.Architecture_ARM_64(),
		MemorySize:           jsii.Number(3008), // the max on every account; ~1.7 vCPU
		EphemeralStorageSize: awscdk.Size_Gibibytes(jsii.Number(10)),
		Timeout:              awscdk.Duration_Minutes(jsii.Number(15)),
		Environment:          envFor("scan"),
		LogGroup:             logs("Scan"),
	})
	scan.AddEventSource(awslambdaeventsources.NewSqsEventSource(queue, &awslambdaeventsources.SqsEventSourceProps{
		BatchSize: jsii.Number(1),
		// Caps parallel clones and GitHub API use, without reserved concurrency.
		MaxConcurrency: jsii.Number(5),
	}))

	readParam := func(name string) awsiam.PolicyStatement {
		return awsiam.NewPolicyStatement(&awsiam.PolicyStatementProps{
			Actions: jsii.Strings("ssm:GetParameter"),
			Resources: jsii.Strings(*stack.FormatArn(&awscdk.ArnComponents{
				Service:      jsii.String("ssm"),
				Resource:     jsii.String("parameter"),
				ResourceName: jsii.String(prefix[1:] + "/" + name),
			})),
		})
	}
	ingest.AddToRolePolicy(readParam("*"))
	scan.AddToRolePolicy(readParam("*"))

	awscdk.NewCfnOutput(stack, jsii.String("WebhookUrl"), &awscdk.CfnOutputProps{Value: url.Url()})
	awscdk.NewCfnOutput(stack, jsii.String("DeadLetterQueue"), &awscdk.CfnOutputProps{Value: dlq.QueueName()})
	newDashboard(stack, queue, dlq, ingest, scan)

	alarm := awslambda.NewDockerImageFunction(stack, jsii.String("Alarm"), &awslambda.DockerImageFunctionProps{
		Code:         code,
		Architecture: awslambda.Architecture_ARM_64(),
		MemorySize:   jsii.Number(256),
		Timeout:      awscdk.Duration_Seconds(jsii.Number(10)),
		Environment: &map[string]*string{
			"GITGUARD_ROLE":           jsii.String("alarm"),
			"SLACK_WEBHOOK_URL_PARAM": jsii.String(prefix + "/slack-webhook-url"),
			"DASHBOARD_URL": jsii.String("https://" + *stack.Region() + ".console.aws.amazon.com/cloudwatch/home?region=" +
				*stack.Region() + "#dashboards/dashboard/" + dashboardName),
		},
		LogGroup: logs("Alarm"),
	})
	alarm.AddToRolePolicy(readParam("slack-webhook-url"))
	newAlarms(stack, queue, dlq, ingest, alarm)
	return stack
}

func contextValue(stack awscdk.Stack, key, def string) string {
	if v, ok := stack.Node().TryGetContext(jsii.String(key)).(string); ok && v != "" {
		return v
	}
	return def
}
