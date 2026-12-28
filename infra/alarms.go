package main

import (
	"github.com/aws/aws-cdk-go/awscdk/v2"
	"github.com/aws/aws-cdk-go/awscdk/v2/awscloudwatch"
	"github.com/aws/aws-cdk-go/awscdk/v2/awscloudwatchactions"
	"github.com/aws/aws-cdk-go/awscdk/v2/awslambda"
	"github.com/aws/aws-cdk-go/awscdk/v2/awssqs"
	"github.com/aws/jsii-runtime-go"
)

// newAlarms calls notify when GitGuard itself breaks and when it recovers.
// Descriptions are the text of the Slack message.
func newAlarms(stack awscdk.Stack, queue, dlq awssqs.Queue, ingest, notify awslambda.Function) {
	action := awscloudwatchactions.NewLambdaAction(notify, &awscloudwatchactions.LambdaActionProps{
		UseUniquePermissionId: jsii.Bool(true), // several alarms share one function
	})
	add := func(id, description string, p awscloudwatch.AlarmProps) {
		p.AlarmDescription = jsii.String(description)
		alarm := awscloudwatch.NewAlarm(stack, jsii.String(id), &p)
		alarm.AddAlarmAction(action)
		alarm.AddOkAction(action)
	}
	opts := func(stat string, period awscdk.Duration) *awscloudwatch.MetricOptions {
		return &awscloudwatch.MetricOptions{Statistic: jsii.String(stat), Period: period}
	}
	fiveMin, hour := awscdk.Duration_Minutes(jsii.Number(5)), awscdk.Duration_Hours(jsii.Number(1))

	add("ScanLost", "a scan failed all its attempts, so a push or repository was not scanned.", awscloudwatch.AlarmProps{
		Metric:            dlq.MetricApproximateNumberOfMessagesVisible(opts("Maximum", fiveMin)),
		Threshold:         jsii.Number(1),
		EvaluationPeriods: jsii.Number(1),
		TreatMissingData:  awscloudwatch.TreatMissingData_NOT_BREACHING,
	})
	add("FallingBehind", "the oldest queued scan has waited over 2 hours.", awscloudwatch.AlarmProps{
		Metric:            queue.MetricApproximateAgeOfOldestMessage(opts("Maximum", fiveMin)),
		Threshold:         jsii.Number(2 * 60 * 60),
		EvaluationPeriods: jsii.Number(1),
		TreatMissingData:  awscloudwatch.TreatMissingData_NOT_BREACHING,
	})
	// A job is deleted from the queue only after its scan succeeds.
	add("GoneQuiet", "no scan has finished for 6 hours. Check the App's webhook and installation.", awscloudwatch.AlarmProps{
		Metric:             queue.MetricNumberOfMessagesDeleted(opts("Sum", hour)),
		Threshold:          jsii.Number(1),
		ComparisonOperator: awscloudwatch.ComparisonOperator_LESS_THAN_THRESHOLD,
		EvaluationPeriods:  jsii.Number(6),
		TreatMissingData:   awscloudwatch.TreatMissingData_BREACHING,
	})
	add("WebhookErrors", "the webhook endpoint returned a server error, so a push may not have been scanned.", awscloudwatch.AlarmProps{
		// Counts crashes and timeouts as well as jobs that could not be queued.
		Metric: awscloudwatch.NewMetric(&awscloudwatch.MetricProps{
			Namespace: jsii.String("AWS/Lambda"), MetricName: jsii.String("Url5xxCount"),
			DimensionsMap: &map[string]*string{"FunctionName": ingest.FunctionName()},
			Statistic:     jsii.String("Sum"), Period: fiveMin,
		}),
		Threshold:         jsii.Number(1),
		EvaluationPeriods: jsii.Number(1),
		TreatMissingData:  awscloudwatch.TreatMissingData_NOT_BREACHING,
	})
}
