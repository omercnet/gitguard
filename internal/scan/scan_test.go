package scan

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/aws/aws-lambda-go/events"
	"github.com/google/go-github/v72/github"
	"github.com/omercnet/gitguard/internal/job"
	"github.com/palantir/go-githubapp/githubapp"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/zricethezav/gitleaks/v8/detect"
	"github.com/zricethezav/gitleaks/v8/report"
)

// fakeToken matches gitleaks' github-pat rule. Built at runtime so this file
// does not trip secret scanners itself.
var fakeToken = "ghp_" + "8Kq2Lm9Xv4Rt7Wz1Np6Ys3Hb5Jc0Df2Ga8Uex"[:36]

func newDetector(t *testing.T) *detect.Detector {
	t.Helper()
	det, err := detect.NewDetectorDefaultConfig()
	require.NoError(t, err)
	return det
}

func TestAddedLinesTracksNewFileLineNumbers(t *testing.T) {
	patch := strings.Join([]string{
		"@@ -10,4 +10,5 @@ func x() {",
		" context10",
		"-removed",
		"+added11",
		"+added12",
		" context13",
		"\\ No newline at end of file",
		"@@ -40 +41,2 @@",
		"+added41",
		" context42",
	}, "\n")

	frags := addedLines(patch)
	require.Len(t, frags, 2)
	assert.Equal(t, "added11\nadded12", frags[0].Raw)
	assert.Equal(t, 11, frags[0].StartLine)
	assert.Equal(t, "added41", frags[1].Raw)
	assert.Equal(t, 41, frags[1].StartLine)
}

// commitsAPI serves GET /repos/o/r/commits/{sha} from the given commits.
func commitsAPI(t *testing.T, commits map[string]*github.RepositoryCommit) *github.Client {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, ok := commits[filepath.Base(r.URL.Path)]
		if !ok {
			http.NotFound(w, r)
			return
		}
		_ = json.NewEncoder(w).Encode(c)
	}))
	t.Cleanup(srv.Close)
	client := github.NewClient(nil)
	client.BaseURL, _ = url.Parse(srv.URL + "/")
	return client
}

func TestScanCommitsAPIReportsSecretAtItsLine(t *testing.T) {
	sha := strings.Repeat("a", 40)
	client := commitsAPI(t, map[string]*github.RepositoryCommit{sha: {Files: []*github.CommitFile{
		{
			Filename: github.Ptr("deploy/app.env"), Status: github.Ptr("modified"), Changes: github.Ptr(1),
			Patch: github.Ptr("@@ -3,2 +3,3 @@\n a=1\n+GITHUB_TOKEN=" + fakeToken + "\n b=2"),
		},
		{Filename: github.Ptr("old.env"), Status: github.Ptr("removed"), Changes: github.Ptr(1)},
	}}})

	det := newDetector(t)
	complete, err := scanCommitsAPI(context.Background(), client, det,
		job.Job{Owner: "o", Repo: "r", Commits: []string{sha}})
	require.NoError(t, err)
	require.True(t, complete)

	findings := det.Findings()
	require.Len(t, findings, 1)
	assert.Equal(t, "deploy/app.env", findings[0].File)
	assert.Equal(t, 4, findings[0].StartLine)
	assert.Equal(t, sha, findings[0].Commit)
}

func TestScanCommitsAPIFallsBackWhenDiffMissing(t *testing.T) {
	sha := strings.Repeat("b", 40)
	client := commitsAPI(t, map[string]*github.RepositoryCommit{sha: {Files: []*github.CommitFile{
		{Filename: github.Ptr("huge.sql"), Status: github.Ptr("modified"), Changes: github.Ptr(50000)},
	}}})

	complete, err := scanCommitsAPI(context.Background(), client, newDetector(t),
		job.Job{Owner: "o", Repo: "r", Commits: []string{sha}})
	require.NoError(t, err)
	assert.False(t, complete)
}

// gitRepo creates a repository with one commit per content, each adding a file.
func gitRepo(t *testing.T, contents ...string) (string, []string) {
	t.Helper()
	dir := t.TempDir()
	git := func(args ...string) string {
		cmd := exec.CommandContext(t.Context(), "git", append([]string{"-C", dir}, args...)...) // #nosec G204 -- test helper
		cmd.Env = append(os.Environ(), "GIT_CONFIG_GLOBAL=/dev/null", "GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@t",
			"GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@t")
		out, err := cmd.CombinedOutput()
		require.NoError(t, err, string(out))
		return strings.TrimSpace(string(out))
	}
	git("init", "-q")
	shas := make([]string, 0, len(contents))
	for i, c := range contents {
		name := fmt.Sprintf("f%d.env", i)
		require.NoError(t, os.WriteFile(filepath.Join(dir, name), []byte(c+"\n"), 0o600))
		git("add", name)
		git("commit", "-qm", name)
		shas = append(shas, git("rev-parse", "HEAD"))
	}
	return dir, shas
}

func TestScanGitOnlyScansListedCommits(t *testing.T) {
	dir, shas := gitRepo(t, "A="+fakeToken, "B="+fakeToken)

	findings, err := scanGit(context.Background(), newDetector(t), dir,
		logOpts(job.Job{Kind: job.Push, Commits: shas[1:]}))
	require.NoError(t, err)
	require.Len(t, findings, 1)
	assert.Equal(t, shas[1], findings[0].Commit)

	all, err := scanGit(context.Background(), newDetector(t), dir, logOpts(job.Job{Kind: job.Backfill}))
	require.NoError(t, err)
	assert.Len(t, all, 2)
}

func TestScanGitFailsOnUnknownCommit(t *testing.T) {
	dir, _ := gitRepo(t, "A="+fakeToken)

	_, err := scanGit(context.Background(), newDetector(t), dir,
		logOpts(job.Job{Kind: job.Push, Commits: []string{strings.Repeat("c", 40)}}))
	require.Error(t, err, "a git failure must not be reported as a clean scan")
}

func TestPushAlert(t *testing.T) {
	push := job.Job{Kind: job.Push, Owner: "acme", Repo: "api", CloneURL: "https://github.com/acme/api.git"}
	pat := report.Finding{
		RuleID: "jwt", File: "a <b>.env", StartLine: 2, Commit: "abc",
		Secret: fakeToken, Match: "T=" + fakeToken, Line: "T=" + fakeToken,
	}
	generic := report.Finding{RuleID: "generic-api-key", File: "g.env", StartLine: 1, Commit: "abc"}

	msg := pushAlert(push, []report.Finding{generic, pat})
	assert.Contains(t, msg, "*1 potential secret(s) pushed to acme/api*")
	assert.Contains(t, msg, "jwt in <https://github.com/acme/api/blob/abc/a%20%3Cb%3E.env#L2|a &lt;b&gt;.env:2>")
	assert.NotContains(t, msg, fakeToken)
	assert.NotContains(t, msg, "g.env")

	// Rule IDs come from the repository's own config.
	custom := pushAlert(push, []report.Finding{{RuleID: "<!channel>", File: "a", StartLine: 1}})
	assert.NotContains(t, custom, "<!channel>")

	many := pushAlert(push, slices.Repeat([]report.Finding{pat}, maxAlertRows+3))
	assert.Equal(t, maxAlertRows, strings.Count(many, "•"))
	assert.Contains(t, many, "...and 3 more")

	assert.Empty(t, pushAlert(push, []report.Finding{generic}))
	assert.Empty(t, pushAlert(job.Job{Kind: job.Backfill}, []report.Finding{pat}))
}

// fakeApps serves every installation client from one fake GitHub API.
type fakeApps struct {
	githubapp.ClientCreator
	client *github.Client
}

func (a fakeApps) NewInstallationClient(int64) (*github.Client, error) { return a.client, nil }

func TestRunAlertsOnPushAndSurvivesAlertFailure(t *testing.T) {
	sha := strings.Repeat("a", 40)
	var conclusion string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/commits/"+sha):
			_ = json.NewEncoder(w).Encode(github.RepositoryCommit{SHA: &sha, Files: []*github.CommitFile{{
				Filename: github.Ptr("a.env"), Status: github.Ptr("added"), Changes: github.Ptr(1),
				Patch: github.Ptr("@@ -0,0 +1 @@\n+T=" + fakeToken),
			}}})
		case strings.Contains(r.URL.Path, "/check-runs"):
			var body struct{ Conclusion string }
			_ = json.NewDecoder(r.Body).Decode(&body)
			conclusion = body.Conclusion
			_, _ = w.Write([]byte(`{"id":1}`))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	client := github.NewClient(nil)
	client.BaseURL, _ = url.Parse(srv.URL + "/")

	var alerts []string
	var logs bytes.Buffer
	s := &Scanner{
		Apps: fakeApps{client: client}, WorkDir: filepath.Join(t.TempDir(), "work"), Log: zerolog.New(&logs),
		Alert: func(_ context.Context, text string) error {
			alerts = append(alerts, text)
			return errors.New("slack is down")
		},
	}
	require.NoError(t, s.Run(t.Context(), job.Job{
		Kind: job.Push, Owner: "o", Repo: "r", CloneURL: "https://github.com/o/r.git", HeadSHA: sha, Commits: []string{sha},
	}))

	require.Len(t, alerts, 1)
	assert.Contains(t, alerts[0], "github-pat")
	assert.Equal(t, "failure", conclusion, "the check still reports the finding")
	assert.Contains(t, logs.String(), "slack is down")
	assert.NotContains(t, logs.String()+alerts[0], fakeToken)
}

func TestOutputNeverIncludesSecretValues(t *testing.T) {
	head := strings.Repeat("d", 40)
	findings := []report.Finding{
		{
			RuleID: "github-pat", File: "a.env", StartLine: 2, EndLine: 2, Commit: head,
			Secret: fakeToken, Match: "T=" + fakeToken, Line: "T=" + fakeToken, Fingerprint: head + ":a.env:github-pat:2",
		},
		{RuleID: "github-pat", File: "b|c.env", StartLine: 9, EndLine: 9, Commit: strings.Repeat("e", 40)},
	}

	conclusion, out := Output(findings, head, false)
	assert.Equal(t, "failure", conclusion)
	require.Len(t, out.Annotations, 1, "only head-commit findings map to lines at head")
	assert.Equal(t, "a.env", out.Annotations[0].GetPath())
	for _, s := range []string{out.GetTitle(), out.GetSummary(), out.GetText()} {
		assert.NotContains(t, s, fakeToken)
	}
	assert.Contains(t, out.GetText(), `b\|c.env`)

	conclusion, out = Output(findings, head, true)
	assert.Equal(t, "neutral", conclusion, "history findings must not block merges")
	assert.Empty(t, out.Annotations)
}

// A warm Lambda runs many jobs in one process; every one needs the full rules,
// whatever the repository config looks like.
func TestDetectorKeepsRulesAcrossJobs(t *testing.T) {
	allowed := "ghp_" + "Zr5Tn8Wc1Qm4Vb7Xk2Lp9Jd6Fs3Hg0Ay5Ue1Ix"[:36]
	empty := filepath.Join(t.TempDir(), "empty.toml")
	require.NoError(t, os.WriteFile(empty, []byte("title = \"empty\"\n"), 0o600))
	for name, toml := range map[string]string{
		"default config": "",
		"repo config":    "[extend]\nuseDefault = true\n",
		"allowlist only": "[allowlist]\nregexes = ['''" + allowed + "''']\n",
		"no rules":       "[extend]\npath = '" + empty + "'\n",
	} {
		t.Run(name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if toml == "" || filepath.Base(r.URL.Path) != ".gitleaks.toml" {
					http.NotFound(w, r)
					return
				}
				_ = json.NewEncoder(w).Encode(github.RepositoryContent{Type: github.Ptr("file"), Content: &toml})
			}))
			t.Cleanup(srv.Close)
			client := github.NewClient(nil)
			client.BaseURL, _ = url.Parse(srv.URL + "/")
			s := &Scanner{WorkDir: t.TempDir()}

			for i := range 5 {
				det, err := s.detector(context.Background(), client, job.Job{Owner: "o", Repo: "r"})
				if name == "no rules" {
					require.ErrorContains(t, err, "no rules")
					continue
				}
				require.NoError(t, err)
				assert.Len(t, det.DetectString("GITHUB_TOKEN="+fakeToken), 1, "job %d", i+1)
				if name == "allowlist only" {
					assert.Empty(t, det.DetectString("GITHUB_TOKEN="+allowed), "job %d", i+1)
				}
			}
		})
	}
}

type failingApps struct{ githubapp.ClientCreator }

func (failingApps) NewInstallationClient(int64) (*github.Client, error) {
	return nil, errors.New("no client")
}

// The dashboard's failed-scans table reads these logs, so jobs that fail
// before the check run exists must be logged too, exactly once.
func TestHandleLogsEarlyFailuresOnce(t *testing.T) {
	for name, tc := range map[string]struct{ body, repo, err string }{
		"undecodable job":     {`{`, "/", "decode job"},
		"client setup failed": {`{"owner":"acme","repo":"api"}`, "acme/api", "installation client"},
	} {
		t.Run(name, func(t *testing.T) {
			var logs bytes.Buffer
			s := &Scanner{Apps: failingApps{}, WorkDir: filepath.Join(t.TempDir(), "work"), Log: zerolog.New(&logs)}

			err := s.Handle(context.Background(), events.SQSEvent{Records: []events.SQSMessage{{Body: tc.body}}})
			require.ErrorContains(t, err, tc.err)

			var entry map[string]any
			require.NoError(t, json.Unmarshal(logs.Bytes(), &entry), "want exactly one log line, got %q", logs.String())
			assert.Equal(t, "error", entry["level"])
			assert.Equal(t, tc.repo, entry["repo"])
			assert.Contains(t, entry["error"], tc.err)
		})
	}
}
