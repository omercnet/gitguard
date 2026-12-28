# GitGuard

A GitHub App that scans pushed commits for secrets with [Gitleaks](https://github.com/gitleaks/gitleaks) and reports the result as a check run. It runs serverless on AWS Lambda.

## How it works

```
GitHub webhook -> ingest Lambda (Function URL) -> SQS FIFO -> scan Lambda -> check run
```

- **Ingest** verifies the webhook signature and queues one job per repository. It does no other work, so GitHub always gets a fast answer. FIFO deduplication drops webhook redeliveries.
- **Push scans** read each new commit's diff from the GitHub API and scan only the added lines, in memory. A secret that was already in a file is not reported again when someone edits the file. If GitHub truncates a diff (very large files, 300+ files in a commit, 2048+ commits in a push), the job falls back to a bare `git clone` and `git log -p`.
- **History scans** run once per repository when the App is installed or a repository is added. They clone the repository and scan its full history. Their check run (`gitguard/history-scan`) is `neutral`, so existing findings never block merges. Push findings (`gitguard/secret-scan`) fail the check.
- Secret values are never logged or shown. Check runs list the rule, file, line, commit and fingerprint.

## Per-repository configuration

Both files are read from the **default branch**, so a push cannot allowlist its own secret.

- `.gitleaks.toml`: a standard [Gitleaks config](https://github.com/gitleaks/gitleaks#configuration). A config with no rules of its own keeps the built-in rules; one that defines rules needs `[extend] useDefault = true` to keep them too.
- `.gitleaksignore`: one fingerprint per line, copied from the check run, to ignore false positives.

## Setup

1. **Create a GitHub App** with these permissions: Contents (read), Checks (write), Metadata (read). Subscribe to **Push** events. Installation events are delivered automatically.
2. **Store the App's secrets** in SSM Parameter Store as SecureString parameters:
   ```bash
   aws ssm put-parameter --type SecureString --name /gitguard/private-key --value file://app.private-key.pem
   aws ssm put-parameter --type SecureString --name /gitguard/webhook-secret --value "$WEBHOOK_SECRET"
   ```
3. **Deploy** (requires Docker and Node):
   ```bash
   cd infra
   npx aws-cdk@2 deploy -c appId=$GITHUB_APP_ID
   ```
   Set the App's webhook URL to the `WebhookUrl` stack output.
4. **Install the App** on your repositories. This starts a history scan of each one.

5. **Slack alerts (optional)**: create an [incoming webhook](https://docs.slack.dev/messaging/sending-messages-using-incoming-webhooks/) for a private channel and store its URL, which is a secret:
   ```bash
   aws ssm put-parameter --type SecureString --name /gitguard/slack-webhook-url --value "$SLACK_WEBHOOK_URL"
   ```
   Create it before deploying, or redeploy afterwards: scan functions that are already running read it only at startup.

Options passed with `-c`: `appId` (required), `paramPrefix` (default `/gitguard`).

### Continuous deployment

`.github/workflows/deploy.yml` deploys on every push to `main` through AWS OIDC once these repository variables are set: `AWS_ROLE_ARN`, `AWS_REGION`, `GITGUARD_APP_ID`.

## Alerts

With the Slack webhook set, GitGuard posts:

- **New secrets**: one message per push scan with the rule, file, line and a link, never the value. `generic-api-key` findings are mostly noise, so they only appear in the check run and on the dashboard. History scans do not alert.
- **Health**, when a problem starts and when it clears:
  - a scan failed all 3 attempts and is in the dead-letter queue. This clears once the queue is empty, and further lost scans do not alert again until then
  - the oldest queued job is over 2 hours old
  - no scan has finished for 6 hours
  - the webhook endpoint returned a server error, so a push may not have been scanned

## Operations

- **Cost**: at typical volumes everything fits in the AWS free tier (Lambda, SQS). Expect a few dollars a month for logs and the ECR image.
- **Concurrency**: at most 5 scans run at once (`MaxConcurrency` on the SQS event source), which bounds GitHub API usage and parallel clones.
- **Failures**: a failed scan marks its check run as failed and is retried. After 3 attempts the job moves to the dead-letter queue (`DeadLetterQueue` output).
- **Limits**: a scan has 15 minutes, 3 GB of memory and 10 GB of disk. Clones are wiped before and after every job.

## Development

```bash
make all     # format, test, security checks, build
make test
make synth   # synthesize the CDK stack
```
