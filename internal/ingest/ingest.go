// Package ingest receives GitHub webhooks, verifies them, and queues scan jobs.
package ingest

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"

	"github.com/aws/aws-lambda-go/events"
	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/sqs"
	"github.com/google/go-github/v72/github"
	"github.com/omercnet/gitguard/internal/job"
	"github.com/rs/zerolog"
)

// maxPushCommits is the most commits GitHub lists in a push payload.
const maxPushCommits = 2048

const zeroSHA = "0000000000000000000000000000000000000000"

// Sender is the subset of the SQS client used here.
type Sender interface {
	SendMessage(ctx context.Context, in *sqs.SendMessageInput, opts ...func(*sqs.Options)) (*sqs.SendMessageOutput, error)
}

// Handler is the ingest Lambda handler, invoked through a Lambda Function URL.
type Handler struct {
	Secret   []byte
	QueueURL string
	SQS      Sender
	Log      zerolog.Logger
}

// Handle verifies the webhook signature and queues one job per repository.
// It never touches git or the GitHub API, so it answers well within GitHub's timeout.
func (h *Handler) Handle(
	ctx context.Context, req events.LambdaFunctionURLRequest,
) (events.LambdaFunctionURLResponse, error) {
	return events.LambdaFunctionURLResponse{StatusCode: h.handle(ctx, req)}, nil
}

func (h *Handler) handle(ctx context.Context, req events.LambdaFunctionURLRequest) int {
	body := []byte(req.Body)
	if req.IsBase64Encoded {
		var err error
		if body, err = base64.StdEncoding.DecodeString(req.Body); err != nil {
			return http.StatusBadRequest
		}
	}

	payload, err := github.ValidatePayloadFromBody(req.Headers["content-type"], bytes.NewReader(body),
		req.Headers["x-hub-signature-256"], h.Secret)
	if err != nil {
		return http.StatusUnauthorized
	}

	eventType, delivery := req.Headers["x-github-event"], req.Headers["x-github-delivery"]
	event, err := github.ParseWebHook(eventType, payload)
	if err != nil {
		// Event types go-github does not know are not ours to handle.
		return http.StatusAccepted
	}

	for _, j := range Jobs(event) {
		if err := h.enqueue(ctx, delivery, j); err != nil {
			h.Log.Error().Err(err).Str("delivery_id", delivery).Str("repo", j.Owner+"/"+j.Repo).Msg("enqueue failed")
			return http.StatusInternalServerError
		}
	}
	return http.StatusAccepted
}

// Jobs maps a webhook event to the scan jobs it needs.
func Jobs(event any) []job.Job {
	switch e := event.(type) {
	case *github.PushEvent:
		return pushJobs(e)
	case *github.InstallationEvent:
		if e.GetAction() != "created" {
			return nil
		}
		return backfills(e.GetInstallation(), e.Repositories)
	case *github.InstallationRepositoriesEvent:
		if e.GetAction() != "added" {
			return nil
		}
		return backfills(e.GetInstallation(), e.RepositoriesAdded)
	}
	return nil
}

func pushJobs(e *github.PushEvent) []job.Job {
	ref := e.GetRef()
	if e.GetDeleted() || !strings.HasPrefix(ref, "refs/heads/") || len(e.Commits) == 0 {
		return nil
	}

	j := job.Job{
		Kind:           job.Push,
		InstallationID: e.GetInstallation().GetID(),
		Owner:          e.GetRepo().GetOwner().GetLogin(),
		Repo:           e.GetRepo().GetName(),
		CloneURL:       e.GetRepo().GetCloneURL(),
		HeadSHA:        e.GetAfter(),
	}

	if len(e.Commits) >= maxPushCommits {
		// The list is truncated: let git work out the range.
		if e.GetBefore() == zeroSHA {
			j.LogOpts = e.GetAfter() + " --not --exclude=" + ref + " --branches"
		} else {
			j.LogOpts = e.GetBefore() + ".." + e.GetAfter()
		}
		return []job.Job{j}
	}

	// Distinct commits are the ones GitHub has not seen on any branch before,
	// so commits merged or cherry-picked from elsewhere are not scanned twice.
	for _, c := range e.Commits {
		if c.GetDistinct() {
			j.Commits = append(j.Commits, c.GetID())
		}
	}
	if len(j.Commits) == 0 {
		return nil
	}
	return []job.Job{j}
}

func backfills(inst *github.Installation, repos []*github.Repository) []job.Job {
	jobs := make([]job.Job, 0, len(repos))
	for _, r := range repos {
		owner, name, _ := strings.Cut(r.GetFullName(), "/")
		jobs = append(jobs, job.Job{
			Kind:           job.Backfill,
			InstallationID: inst.GetID(),
			Owner:          owner,
			Repo:           name,
		})
	}
	return jobs
}

func (h *Handler) enqueue(ctx context.Context, delivery string, j job.Job) error {
	body, err := json.Marshal(j)
	if err != nil {
		return fmt.Errorf("encode job: %w", err)
	}
	repo := j.Owner + "/" + j.Repo
	// FIFO dedupe drops GitHub redeliveries of the same webhook.
	dedupe := sha256.Sum256([]byte(delivery + "/" + repo))
	_, err = h.SQS.SendMessage(ctx, &sqs.SendMessageInput{
		QueueUrl:               aws.String(h.QueueURL),
		MessageBody:            aws.String(string(body)),
		MessageGroupId:         aws.String(repo),
		MessageDeduplicationId: aws.String(hex.EncodeToString(dedupe[:])),
	})
	if err != nil {
		return fmt.Errorf("send message: %w", err)
	}
	return nil
}
