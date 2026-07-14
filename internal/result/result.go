package result

import "time"

const Version = "v1"

type Error struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

type Response struct {
	Version         string    `json:"version"`
	OK              bool      `json:"ok"`
	ExecutionID     string    `json:"execution_id"`
	Host            string    `json:"host,omitempty"`
	Risk            string    `json:"risk,omitempty"`
	DryRun          bool      `json:"dry_run"`
	StartedAt       time.Time `json:"started_at"`
	CompletedAt     time.Time `json:"completed_at"`
	Stdout          string    `json:"stdout"`
	Stderr          string    `json:"stderr"`
	ExitCode        *int      `json:"exit_code"`
	OutputTruncated bool      `json:"output_truncated"`
	Warnings        []string  `json:"warnings,omitempty"`
	Error           *Error    `json:"error"`
}

func Failure(id, host, risk string, dryRun bool, code, message string) Response {
	now := time.Now().UTC()
	return Response{Version: Version, ExecutionID: id, Host: host, Risk: risk, DryRun: dryRun, StartedAt: now, CompletedAt: now, Error: &Error{Code: code, Message: message}}
}
