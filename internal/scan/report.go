package scan

import (
	"fmt"
	"net/url"
	"strings"

	"github.com/google/go-github/v72/github"
	"github.com/omercnet/gitguard/internal/alert"
	"github.com/omercnet/gitguard/internal/job"
	"github.com/zricethezav/gitleaks/v8/report"
)

const (
	maxAnnotations = 50  // GitHub's per-request limit
	maxRows        = 200 // keeps the text well under GitHub's 65535-char limit
	maxAlertRows   = 10

	// genericRule matches any random-looking string near a word like "key". It is
	// most of all findings and mostly noise, so it is reported but never alerted.
	genericRule = "generic-api-key"
)

// Output builds the check run result. Secret values are never included:
// only rule, location and fingerprint.
func Output(findings []report.Finding, head string, history bool) (string, *github.CheckRunOutput) {
	if len(findings) == 0 {
		return "success", &github.CheckRunOutput{
			Title:   github.Ptr("No secrets found"),
			Summary: github.Ptr("GitGuard found no secrets."),
		}
	}

	// A history scan reports what is already there; it should not block merges.
	conclusion := "failure"
	where := "in this push"
	if history {
		conclusion, where = "neutral", "in the repository history"
	}

	summary := fmt.Sprintf("GitGuard found %d potential secret(s) %s. Values are never shown here.\n\n"+
		"Rotate any real secret: removing it from git does not make it safe. "+
		"To ignore a false positive, add its fingerprint to `.gitleaksignore` on the default branch.", len(findings), where)

	var text strings.Builder
	text.WriteString("| Rule | File | Line | Commit | Fingerprint |\n|---|---|---|---|---|\n")
	var annotations []*github.CheckRunAnnotation
	for i, f := range findings {
		if i < maxRows {
			fmt.Fprintf(&text, "| %s | %s | %d | %s | `%s` |\n",
				f.RuleID, cell(f.File), f.StartLine, short(f.Commit), cell(f.Fingerprint))
		}
		// Line numbers only match the file at head for findings in the head commit.
		if !history && f.Commit == head && len(annotations) < maxAnnotations {
			annotations = append(annotations, &github.CheckRunAnnotation{
				Path:            github.Ptr(f.File),
				StartLine:       github.Ptr(f.StartLine),
				EndLine:         github.Ptr(f.EndLine),
				AnnotationLevel: github.Ptr("failure"),
				Title:           github.Ptr(f.RuleID),
				Message:         github.Ptr(f.Description),
			})
		}
	}
	if len(findings) > maxRows {
		fmt.Fprintf(&text, "\n...and %d more.\n", len(findings)-maxRows)
	}

	return conclusion, &github.CheckRunOutput{
		Title:       github.Ptr(fmt.Sprintf("%d potential secret(s) found", len(findings))),
		Summary:     github.Ptr(summary),
		Text:        github.Ptr(text.String()),
		Annotations: annotations,
	}
}

// pushAlert describes new secrets in a push: location only, never the value.
// It is empty when there is nothing to alert on. History scans never alert:
// they report what is already there.
func pushAlert(j job.Job, findings []report.Finding) string {
	if j.Kind != job.Push {
		return ""
	}
	repoURL := strings.TrimSuffix(j.CloneURL, ".git")
	var rows strings.Builder
	n := 0
	for _, f := range findings {
		if f.RuleID == genericRule {
			continue
		}
		if n++; n <= maxAlertRows {
			link := fmt.Sprintf("%s/blob/%s/%s#L%d", repoURL, f.Commit, (&url.URL{Path: f.File}).EscapedPath(), f.StartLine)
			fmt.Fprintf(&rows, "\n• %s in <%s|%s:%d>", alert.Escape(f.RuleID), link, alert.Escape(f.File), f.StartLine)
		}
	}
	if n == 0 {
		return ""
	}
	if n > maxAlertRows {
		fmt.Fprintf(&rows, "\n...and %d more in the commit's `%s` check", n-maxAlertRows, checkPush)
	}
	return fmt.Sprintf(":rotating_light: *%d potential secret(s) pushed to %s/%s*%s\n"+
		"If real, revoke it: removing it from git is not enough.",
		n, j.Owner, j.Repo, rows.String())
}

func cell(s string) string { return strings.ReplaceAll(s, "|", `\|`) }

func short(sha string) string {
	if len(sha) > 7 {
		return sha[:7]
	}
	return sha
}
