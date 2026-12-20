package ingest

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"testing"

	"github.com/aws/aws-lambda-go/events"
	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/sqs"
	"github.com/google/go-github/v72/github"
	"github.com/omercnet/gitguard/internal/job"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func push(before string, commits ...*github.HeadCommit) *github.PushEvent {
	return &github.PushEvent{
		Ref:          github.Ptr("refs/heads/feature"),
		Before:       github.Ptr(before),
		After:        github.Ptr("bbb"),
		Commits:      commits,
		Repo:         &github.PushEventRepository{Name: github.Ptr("r"), Owner: &github.User{Login: github.Ptr("o")}},
		Installation: &github.Installation{ID: github.Ptr(int64(7))},
	}
}

func commit(id string, distinct bool) *github.HeadCommit {
	return &github.HeadCommit{ID: github.Ptr(id), Distinct: github.Ptr(distinct)}
}

func TestPushScansOnlyDistinctCommits(t *testing.T) {
	jobs := Jobs(push("aaa", commit("c1", false), commit("c2", true)))
	require.Len(t, jobs, 1)
	assert.Equal(t, []string{"c2"}, jobs[0].Commits)
	assert.Equal(t, "bbb", jobs[0].HeadSHA)
	assert.Equal(t, int64(7), jobs[0].InstallationID)
}

func TestPushWithNothingNewIsSkipped(t *testing.T) {
	assert.Empty(t, Jobs(push("aaa", commit("c1", false))))
	assert.Empty(t, Jobs(push("aaa")))

	tag := push("aaa", commit("c1", true))
	tag.Ref = github.Ptr("refs/tags/v1")
	assert.Empty(t, Jobs(tag))

	deleted := push("aaa", commit("c1", true))
	deleted.Deleted = github.Ptr(true)
	assert.Empty(t, Jobs(deleted))
}

func TestTruncatedPushFallsBackToGitRange(t *testing.T) {
	many := make([]*github.HeadCommit, maxPushCommits)
	for i := range many {
		many[i] = commit("c", true)
	}

	jobs := Jobs(push("aaa", many...))
	require.Len(t, jobs, 1)
	assert.Equal(t, "aaa..bbb", jobs[0].LogOpts)
	assert.Empty(t, jobs[0].Commits)

	jobs = Jobs(push(zeroSHA, many...))
	assert.Equal(t, "bbb --not --exclude=refs/heads/feature --branches", jobs[0].LogOpts)
}

func TestInstallBackfillsEveryRepository(t *testing.T) {
	ev := &github.InstallationEvent{
		Action:       github.Ptr("created"),
		Installation: &github.Installation{ID: github.Ptr(int64(7))},
		Repositories: []*github.Repository{{FullName: github.Ptr("o/a")}, {FullName: github.Ptr("o/b")}},
	}
	jobs := Jobs(ev)
	require.Len(t, jobs, 2)
	assert.Equal(t, job.Job{Kind: job.Backfill, InstallationID: 7, Owner: "o", Repo: "b"}, jobs[1])

	ev.Action = github.Ptr("deleted")
	assert.Empty(t, Jobs(ev))
}

type fakeSQS struct{ sent []*sqs.SendMessageInput }

func (f *fakeSQS) SendMessage(
	_ context.Context, in *sqs.SendMessageInput, _ ...func(*sqs.Options),
) (*sqs.SendMessageOutput, error) {
	f.sent = append(f.sent, in)
	return &sqs.SendMessageOutput{}, nil
}

func request(t *testing.T, secret string, ev any) events.LambdaFunctionURLRequest {
	t.Helper()
	body, err := json.Marshal(ev)
	require.NoError(t, err)
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write(body)
	return events.LambdaFunctionURLRequest{
		Body: string(body),
		Headers: map[string]string{
			"content-type":        "application/json",
			"x-github-event":      "push",
			"x-github-delivery":   "d-1",
			"x-hub-signature-256": "sha256=" + hex.EncodeToString(mac.Sum(nil)),
		},
	}
}

func TestHandleRejectsBadSignatureAndQueuesValidPush(t *testing.T) {
	q := &fakeSQS{}
	h := &Handler{Secret: []byte("s3cret"), QueueURL: "q", SQS: q, Log: zerolog.Nop()}
	ev := push("aaa", commit("c1", true))

	resp, err := h.Handle(context.Background(), request(t, "wrong", ev))
	require.NoError(t, err)
	assert.Equal(t, http.StatusUnauthorized, resp.StatusCode)
	assert.Empty(t, q.sent)

	resp, err = h.Handle(context.Background(), request(t, "s3cret", ev))
	require.NoError(t, err)
	assert.Equal(t, http.StatusAccepted, resp.StatusCode)
	require.Len(t, q.sent, 1)
	assert.Equal(t, "o/r", aws.ToString(q.sent[0].MessageGroupId))

	var got job.Job
	require.NoError(t, json.Unmarshal([]byte(aws.ToString(q.sent[0].MessageBody)), &got))
	assert.Equal(t, []string{"c1"}, got.Commits)
}
