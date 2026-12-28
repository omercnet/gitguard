// Package scan runs queued scan jobs and reports results as GitHub check runs.
package scan

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"time"

	"github.com/aws/aws-lambda-go/events"
	"github.com/google/go-github/v72/github"
	"github.com/omercnet/gitguard/internal/job"
	"github.com/palantir/go-githubapp/githubapp"
	"github.com/rs/zerolog"
	"github.com/zricethezav/gitleaks/v8/report"
)

const (
	checkPush    = "gitguard/secret-scan"
	checkHistory = "gitguard/history-scan"
)

// Scanner is the scan Lambda handler.
type Scanner struct {
	Apps githubapp.ClientCreator
	// WorkDir holds clones and is wiped before and after every job:
	// warm Lambda containers reuse /tmp across invocations.
	WorkDir string
	Log     zerolog.Logger
	// Alert, when set, is called with a message about new secrets in a push.
	Alert func(ctx context.Context, text string) error
}

// Handle processes SQS records. The event source uses batch size 1.
func (s *Scanner) Handle(ctx context.Context, ev events.SQSEvent) error {
	for _, rec := range ev.Records {
		var j job.Job
		err := json.Unmarshal([]byte(rec.Body), &j)
		if err != nil {
			err = fmt.Errorf("decode job: %w", err)
		} else {
			err = s.Run(ctx, j)
		}
		if err != nil {
			// The one error log per failed job: feeds the dashboard's failed-scans table.
			s.Log.Error().Err(err).Str("kind", string(j.Kind)).Str("repo", j.Owner+"/"+j.Repo).Msg("scan failed")
			return err
		}
	}
	return nil
}

// Run scans one job and reports the result as a check run.
func (s *Scanner) Run(ctx context.Context, j job.Job) error {
	log := s.Log.With().Str("kind", string(j.Kind)).Str("repo", j.Owner+"/"+j.Repo).Logger()

	if err := os.RemoveAll(s.WorkDir); err != nil {
		return fmt.Errorf("clean work dir: %w", err)
	}
	if err := os.MkdirAll(s.WorkDir, 0o700); err != nil {
		return fmt.Errorf("create work dir: %w", err)
	}
	defer os.RemoveAll(s.WorkDir)

	client, err := s.Apps.NewInstallationClient(j.InstallationID)
	if err != nil {
		return fmt.Errorf("installation client: %w", err)
	}

	history := j.Kind == job.Backfill
	if history {
		repo, _, err := client.Repositories.Get(ctx, j.Owner, j.Repo)
		if err != nil {
			return fmt.Errorf("get repo: %w", err)
		}
		if repo.GetArchived() || repo.GetSize() == 0 {
			log.Info().Msg("skipping archived or empty repository")
			return nil
		}
		branch, _, err := client.Repositories.GetBranch(ctx, j.Owner, j.Repo, repo.GetDefaultBranch(), 0)
		if err != nil {
			return fmt.Errorf("get default branch: %w", err)
		}
		j.CloneURL, j.HeadSHA = repo.GetCloneURL(), branch.GetCommit().GetSHA()
	}

	check, _, err := client.Checks.CreateCheckRun(ctx, j.Owner, j.Repo, github.CreateCheckRunOptions{
		Name:    checkName(j),
		HeadSHA: j.HeadSHA,
		Status:  github.Ptr("in_progress"),
	})
	if err != nil {
		return fmt.Errorf("create check run: %w", err)
	}

	start := time.Now()
	findings, err := s.findings(ctx, client, j)
	if err != nil {
		s.complete(ctx, client, j, check.GetID(), "failure", &github.CheckRunOutput{
			Title:   github.Ptr("Scan failed"),
			Summary: github.Ptr("GitGuard could not complete the scan. It will be retried."),
		}, log)
		return err
	}

	conclusion, output := Output(findings, j.HeadSHA, history)
	s.complete(ctx, client, j, check.GetID(), conclusion, output, log)
	s.announce(ctx, j, findings, log)
	log.Info().Int("findings", len(findings)).Dur("took", time.Since(start)).Str("conclusion", conclusion).Msg("scan done")
	return nil
}

// announce logs each finding and alerts on new secrets.
func (s *Scanner) announce(ctx context.Context, j job.Job, findings []report.Finding, log zerolog.Logger) {
	for _, f := range findings {
		// Location only, never the secret: feeds the findings table on the dashboard.
		log.Info().Str("rule", f.RuleID).Str("file", f.File).Int("line", f.StartLine).
			Str("commit", f.Commit).Msg("finding")
	}
	if msg := pushAlert(j, findings); msg != "" && s.Alert != nil {
		// The check run already reports the findings: a failed alert must not fail the scan.
		if err := s.Alert(ctx, msg); err != nil {
			log.Error().Err(err).Msg("alert failed")
		}
	}
}

func (s *Scanner) complete(ctx context.Context, client *github.Client, j job.Job, id int64,
	conclusion string, output *github.CheckRunOutput, log zerolog.Logger,
) {
	_, _, err := client.Checks.UpdateCheckRun(ctx, j.Owner, j.Repo, id, github.UpdateCheckRunOptions{
		Name:        checkName(j),
		Status:      github.Ptr("completed"),
		Conclusion:  github.Ptr(conclusion),
		CompletedAt: &github.Timestamp{Time: time.Now()},
		Output:      output,
	})
	if err != nil {
		log.Error().Err(err).Msg("update check run failed")
	}
}

func checkName(j job.Job) string {
	if j.Kind == job.Backfill {
		return checkHistory
	}
	return checkPush
}

func (s *Scanner) findings(ctx context.Context, client *github.Client, j job.Job) ([]report.Finding, error) {
	det, err := s.detector(ctx, client, j)
	if err != nil {
		return nil, err
	}

	if j.Kind == job.Push && j.LogOpts == "" {
		complete, err := scanCommitsAPI(ctx, client, det, j)
		if err != nil {
			return nil, err
		}
		if complete {
			return det.Findings(), nil
		}
		// A diff was truncated or too large for the API: start over with git.
		if det, err = s.detector(ctx, client, j); err != nil {
			return nil, err
		}
	}

	dir, err := s.clone(ctx, j)
	if err != nil {
		return nil, err
	}
	return scanGit(ctx, det, dir, logOpts(j))
}

// logOpts picks the `git log` range for a git scan. Empty means full history.
func logOpts(j job.Job) string {
	switch {
	case j.Kind == job.Backfill:
		return ""
	case j.LogOpts != "":
		return j.LogOpts
	default:
		opts := "--no-walk"
		for _, c := range j.Commits {
			opts += " " + c
		}
		return opts
	}
}
