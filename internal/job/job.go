// Package job defines the scan jobs passed from ingest to scan through SQS.
package job

// Kind selects how a repository is scanned.
type Kind string

const (
	// Push scans the commits a push introduced.
	Push Kind = "push"
	// Backfill scans the full history of a repository once, at install time.
	Backfill Kind = "backfill"
)

// Job is the SQS message body.
type Job struct {
	Kind           Kind   `json:"kind"`
	InstallationID int64  `json:"installation_id"`
	Owner          string `json:"owner"`
	Repo           string `json:"repo"`
	// Push only.
	CloneURL string   `json:"clone_url,omitempty"`
	HeadSHA  string   `json:"head_sha,omitempty"`
	Commits  []string `json:"commits,omitempty"`
	// LogOpts, when set, forces a git scan with these `git log` options
	// (used when the webhook's commit list was truncated).
	LogOpts string `json:"log_opts,omitempty"`
}
