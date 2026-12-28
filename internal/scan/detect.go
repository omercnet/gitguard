package scan

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	_ "unsafe" // for go:linkname

	"github.com/google/go-github/v72/github"
	"github.com/omercnet/gitguard/internal/job"
	"github.com/spf13/viper"
	"github.com/zricethezav/gitleaks/v8/cmd/scm"
	"github.com/zricethezav/gitleaks/v8/config"
	"github.com/zricethezav/gitleaks/v8/detect"
	"github.com/zricethezav/gitleaks/v8/report"
	"github.com/zricethezav/gitleaks/v8/sources"
)

// extendDepth is gitleaks' process-wide count of config extensions. It is never
// reset, and at 2 gitleaks silently stops loading the default rules, so a warm
// Lambda would scan with no rules and report every repository as clean.
//
//go:linkname extendDepth github.com/zricethezav/gitleaks/v8/config.extendDepth
var extendDepth int

// maxCommitFiles is the most files the commits API returns without paging.
const maxCommitFiles = 300

// detector builds a fresh detector per job (gitleaks detectors accumulate
// findings). A repo can tune rules with .gitleaks.toml and suppress findings
// with .gitleaksignore. Both are read from the default branch, not the pushed
// commit, so a push cannot allowlist its own secret.
func (s *Scanner) detector(ctx context.Context, client *github.Client, j job.Job) (*detect.Detector, error) {
	vc := config.ViperConfig{Extend: config.Extend{UseDefault: true}}
	raw, err := repoFile(ctx, client, j, ".gitleaks.toml")
	if err != nil {
		return nil, err
	}
	if raw != nil {
		v := viper.New()
		v.SetConfigType("toml")
		if err := v.ReadConfig(bytes.NewReader(raw)); err != nil {
			return nil, fmt.Errorf("parse .gitleaks.toml: %w", err)
		}
		vc = config.ViperConfig{}
		if err := v.Unmarshal(&vc); err != nil {
			return nil, fmt.Errorf("parse .gitleaks.toml: %w", err)
		}
		// gitleaks runs no rules for a config that only allowlists: keep the defaults.
		if len(vc.Rules) == 0 && vc.Extend.Path == "" {
			vc.Extend.UseDefault = true
		}
	}
	extendDepth = 0
	cfg, err := vc.Translate()
	if err != nil {
		return nil, fmt.Errorf("gitleaks config: %w", err)
	}
	if len(cfg.Rules) == 0 {
		return nil, errors.New("gitleaks config has no rules") // would pass as a clean scan
	}
	det := detect.NewDetector(cfg)

	raw, err = repoFile(ctx, client, j, ".gitleaksignore")
	if err != nil {
		return nil, err
	}
	if raw != nil {
		path := filepath.Join(s.WorkDir, ".gitleaksignore")
		if err := os.WriteFile(path, raw, 0o600); err != nil {
			return nil, fmt.Errorf("write .gitleaksignore: %w", err)
		}
		if err := det.AddGitleaksIgnore(path); err != nil {
			return nil, fmt.Errorf("load .gitleaksignore: %w", err)
		}
	}
	return det, nil
}

// repoFile reads a file from the default branch; nil when it does not exist.
func repoFile(ctx context.Context, client *github.Client, j job.Job, path string) ([]byte, error) {
	f, _, resp, err := client.Repositories.GetContents(ctx, j.Owner, j.Repo, path, nil)
	if resp != nil && resp.StatusCode == http.StatusNotFound {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	if f == nil {
		return nil, nil // a directory, not a file
	}
	content, err := f.GetContent()
	if err != nil {
		return nil, fmt.Errorf("decode %s: %w", path, err)
	}
	return []byte(content), nil
}

// scanCommitsAPI scans the lines each commit added, using the diffs from the
// commits API: no clone needed. It returns false when a diff is incomplete and
// the job must fall back to git.
func scanCommitsAPI(ctx context.Context, client *github.Client, det *detect.Detector, j job.Job) (bool, error) {
	var frags fragments
	for _, sha := range j.Commits {
		c, _, err := client.Repositories.GetCommit(ctx, j.Owner, j.Repo, sha, nil)
		if err != nil {
			return false, fmt.Errorf("get commit %s: %w", sha, err)
		}
		if len(c.Files) >= maxCommitFiles {
			return false, nil
		}
		for _, f := range c.Files {
			if f.GetStatus() == "removed" {
				continue
			}
			if f.GetPatch() == "" {
				if f.GetChanges() > 0 {
					return false, nil // diff too large for the API
				}
				continue // binary or rename without changes
			}
			for _, frag := range addedLines(f.GetPatch()) {
				frag.FilePath, frag.CommitSHA = f.GetFilename(), sha
				frags = append(frags, frag)
			}
		}
	}
	if _, err := det.DetectSource(ctx, frags); err != nil {
		return false, fmt.Errorf("detect: %w", err)
	}
	return true, nil
}

// fragments is a gitleaks source over in-memory fragments.
type fragments []sources.Fragment

func (fs fragments) Fragments(_ context.Context, yield sources.FragmentsFunc) error {
	for _, f := range fs {
		if err := yield(f, nil); err != nil {
			return err
		}
	}
	return nil
}

// addedLines splits a unified diff into runs of consecutive added lines,
// each with the line number it starts at in the new file.
func addedLines(patch string) []sources.Fragment {
	var (
		out   []sources.Fragment
		run   []string
		start int
		line  int
	)
	flush := func() {
		if len(run) > 0 {
			out = append(out, sources.Fragment{Raw: strings.Join(run, "\n"), StartLine: start})
			run = nil
		}
	}
	for _, l := range strings.Split(patch, "\n") {
		switch {
		case strings.HasPrefix(l, "@@"):
			flush()
			line = hunkNewStart(l)
		case strings.HasPrefix(l, "+"):
			if len(run) == 0 {
				start = line
			}
			run = append(run, l[1:])
			line++
		case strings.HasPrefix(l, "-"), strings.HasPrefix(l, `\`):
			// Removed lines do not exist in the new file; "\ No newline" is metadata.
		default:
			flush()
			line++
		}
	}
	flush()
	return out
}

// hunkNewStart parses c from "@@ -a,b +c,d @@".
func hunkNewStart(header string) int {
	_, after, ok := strings.Cut(header, " +")
	if !ok {
		return 0
	}
	end := strings.IndexAny(after, ", ")
	if end < 0 {
		return 0
	}
	n, _ := strconv.Atoi(after[:end])
	return n
}

// clone makes a bare clone with a token scoped to this repository, read-only.
// The token goes through git's environment config, not the URL or argv, so it
// is never written to the clone's config or shown in process listings.
func (s *Scanner) clone(ctx context.Context, j job.Job) (string, error) {
	app, err := s.Apps.NewAppClient()
	if err != nil {
		return "", fmt.Errorf("app client: %w", err)
	}
	tok, _, err := app.Apps.CreateInstallationToken(ctx, j.InstallationID, &github.InstallationTokenOptions{
		Repositories: []string{j.Repo},
		Permissions:  &github.InstallationPermissions{Contents: github.Ptr("read")},
	})
	if err != nil {
		return "", fmt.Errorf("installation token: %w", err)
	}
	if j.CloneURL == "" {
		return "", errors.New("missing clone URL")
	}

	dir := filepath.Join(s.WorkDir, "repo.git")
	auth := base64.StdEncoding.EncodeToString([]byte("x-access-token:" + tok.GetToken()))
	var pushed []string
	if j.Kind == job.Push {
		pushed = append([]string{j.HeadSHA}, j.Commits...)
	}
	return dir, cloneRepo(ctx, j.CloneURL, dir, auth, pushed)
}

// cloneRepo makes a bare clone and fetches the pushed commits by hash: a clone
// lacks commits whose branch was force-pushed or deleted since, but GitHub
// still serves them, so a secret in one is still exposed.
func cloneRepo(ctx context.Context, url, dir, auth string, pushed []string) error {
	git := func(args ...string) error {
		// #nosec G204 -- fixed binary, no shell; the URL and hashes come from GitHub.
		cmd := exec.CommandContext(ctx, "git", args...)
		cmd.Env = append(os.Environ(),
			"GIT_TERMINAL_PROMPT=0",
			"GIT_CONFIG_COUNT=1",
			"GIT_CONFIG_KEY_0=http.extraHeader",
			"GIT_CONFIG_VALUE_0=Authorization: Basic "+auth,
		)
		if out, err := cmd.CombinedOutput(); err != nil {
			return fmt.Errorf("git: %w: %s", err, out)
		}
		return nil
	}
	if err := git("clone", "--bare", "--quiet", url, dir); err != nil {
		return err
	}
	if len(pushed) == 0 {
		return nil
	}
	return git(append([]string{"--git-dir=" + dir, "fetch", "--quiet", "origin"}, pushed...)...)
}

// scanGit runs gitleaks over `git log -p` of a local repository.
func scanGit(ctx context.Context, det *detect.Detector, dir, logOpts string) ([]report.Finding, error) {
	cmd, err := sources.NewGitLogCmdContext(ctx, dir, logOpts)
	if err != nil {
		return nil, fmt.Errorf("git log: %w", err)
	}
	src := &strictGit{Git: &sources.Git{
		Cmd:             cmd,
		Config:          &det.Config,
		Remote:          &sources.RemoteInfo{Platform: scm.NoPlatform},
		Sema:            det.Sema,
		MaxArchiveDepth: det.MaxArchiveDepth,
	}}
	findings, err := det.DetectSource(ctx, src)
	if err == nil {
		err = src.err
	}
	return findings, err
}

// strictGit turns git errors into a failed scan. gitleaks only logs them,
// which would report a repo as clean after, say, a bad revision.
type strictGit struct {
	*sources.Git
	err error
}

func (s *strictGit) Fragments(ctx context.Context, yield sources.FragmentsFunc) error {
	return s.Git.Fragments(ctx, func(f sources.Fragment, err error) error { //nolint:wrapcheck // wrapped below
		if err != nil {
			s.err = fmt.Errorf("git log: %w", err)
			return s.err
		}
		return yield(f, nil)
	})
}
