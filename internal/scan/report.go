package scan

import (
	"fmt"
	"strings"

	"github.com/google/go-github/v72/github"
	"github.com/zricethezav/gitleaks/v8/report"
)

const (
	maxAnnotations = 50  // GitHub's per-request limit
	maxRows        = 200 // keeps the text well under GitHub's 65535-char limit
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

func cell(s string) string { return strings.ReplaceAll(s, "|", `\|`) }

func short(sha string) string {
	if len(sha) > 7 {
		return sha[:7]
	}
	return sha
}
