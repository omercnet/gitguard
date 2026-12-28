package main

import (
	"github.com/aws/aws-cdk-go/awscdk/v2"
	"github.com/aws/aws-cdk-go/awscdk/v2/awscloudwatch"
	"github.com/aws/aws-cdk-go/awscdk/v2/awslambda"
	"github.com/aws/aws-cdk-go/awscdk/v2/awssqs"
	"github.com/aws/jsii-runtime-go"
)

const dashboardName = "GitGuard"

// newDashboard builds one CloudWatch page from the queue, function metrics and
// the scan function's structured logs. Logs carry locations, never secret values.
func newDashboard(stack awscdk.Stack, queue, dlq awssqs.Queue, ingest, scan awslambda.Function) {
	hour := awscdk.Duration_Hours(jsii.Number(1))
	logs := &[]*string{scan.LogGroup().LogGroupName()}
	query := func(title string, width, height float64, q string, view awscloudwatch.LogQueryVisualizationType) awscloudwatch.IWidget {
		return awscloudwatch.NewLogQueryWidget(&awscloudwatch.LogQueryWidgetProps{
			Title: jsii.String(title), Width: jsii.Number(width), Height: jsii.Number(height),
			LogGroupNames: logs, QueryString: jsii.String(q), View: view,
		})
	}
	graph := func(title string, metrics ...awscloudwatch.IMetric) awscloudwatch.IWidget {
		return awscloudwatch.NewGraphWidget(&awscloudwatch.GraphWidgetProps{
			Title: jsii.String(title), Width: jsii.Number(8), Height: jsii.Number(6), Left: &metrics,
		})
	}
	sum := &awscloudwatch.MetricOptions{Statistic: jsii.String("Sum"), Period: hour}
	maxi := &awscloudwatch.MetricOptions{Statistic: jsii.String("Maximum"), Period: awscdk.Duration_Minutes(jsii.Number(5))}

	awscloudwatch.NewDashboard(stack, jsii.String("Dashboard"), &awscloudwatch.DashboardProps{
		DashboardName:   jsii.String(dashboardName),
		DefaultInterval: awscdk.Duration_Days(jsii.Number(7)),
		Widgets: &[]*[]awscloudwatch.IWidget{
			{
				awscloudwatch.NewSingleValueWidget(&awscloudwatch.SingleValueWidgetProps{
					Title: jsii.String("Queue now"), Width: jsii.Number(8), Height: jsii.Number(6),
					Metrics: &[]awscloudwatch.IMetric{
						queue.MetricApproximateNumberOfMessagesVisible(maxi),
						queue.MetricApproximateNumberOfMessagesNotVisible(maxi),
						dlq.MetricApproximateNumberOfMessagesVisible(maxi),
					},
				}),
				graph("Invocations / hour", ingest.MetricInvocations(sum), scan.MetricInvocations(sum)),
				graph("Errors / hour", ingest.MetricErrors(sum), scan.MetricErrors(sum)),
			},
			{
				query("Scans by conclusion / hour", 12, 6,
					`filter message = "scan done" | stats count(*) by conclusion, bin(1h)`,
					awscloudwatch.LogQueryVisualizationType_STACKEDAREA),
				query("Scans by kind", 12, 6,
					`filter message = "scan done" | stats count(*) as scans, sum(findings) as total_findings, `+
						`avg(took) / 1000 as avg_seconds by kind`,
					awscloudwatch.LogQueryVisualizationType_TABLE),
			},
			{
				query("Findings by repo and rule", 12, 9,
					`filter message = "finding" | stats count(*) as findings, count_distinct(file) as files by repo, rule `+
						`| sort findings desc | limit 100`,
					awscloudwatch.LogQueryVisualizationType_TABLE),
				query("Recent findings", 12, 9,
					`filter message = "finding" | fields @timestamp, kind, repo, rule, file, line, substr(commit, 0, 7) as sha `+
						`| sort @timestamp desc | limit 100`,
					awscloudwatch.LogQueryVisualizationType_TABLE),
			},
			{
				query("Failed scans", 24, 6,
					`filter level = "error" | fields @timestamp, kind, repo, message, error `+
						`| sort @timestamp desc | limit 50`,
					awscloudwatch.LogQueryVisualizationType_TABLE),
			},
		},
	})
}
