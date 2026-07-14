package app

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"strings"
	"time"

	"github.com/example/lazyssh/internal/approval"
	"github.com/example/lazyssh/internal/audit"
	"github.com/example/lazyssh/internal/classify"
	"github.com/example/lazyssh/internal/config"
	"github.com/example/lazyssh/internal/result"
	"github.com/example/lazyssh/internal/sshclient"
)

type Options struct {
	HostAlias, Command, ConfigPath, AuditPath string
	Timeout                                   time.Duration
	DryRun                                    bool
	ApprovalID                                string
	MaxOutputBytes                            int
	Agent                                     bool
}

type HostCheckOptions struct {
	HostAlias, ConfigPath, AuditPath string
	Timeout                          time.Duration
}

func Execute(options Options) result.Response {
	id := executionID()
	risk := classify.Command(options.Command)
	if strings.TrimSpace(options.HostAlias) == "" || strings.TrimSpace(options.Command) == "" {
		return finish(options, result.Failure(id, options.HostAlias, string(risk), options.DryRun, "invalid_arguments", "host and command are required"))
	}
	host, err := config.Load(options.ConfigPath, options.HostAlias)
	if err != nil {
		return finish(options, result.Failure(id, options.HostAlias, string(risk), options.DryRun, "invalid_config", err.Error()))
	}
	if options.Agent && host.PasswordRef != "" {
		return finish(options, result.Failure(id, options.HostAlias, string(risk), options.DryRun, "agent_password_auth_denied", "agent execution cannot use password authentication; configure a key, certificate, or ssh-agent"))
	}
	if risk == classify.Read {
		if options.Agent && len(host.AllowedReadCommands) == 0 {
			return finish(options, result.Failure(id, options.HostAlias, string(risk), options.DryRun, "command_not_allowed", "agent execution requires an explicit reviewed read allowlist for this host"))
		}
		if !host.AllowsReadCommand(options.Command) {
			return finish(options, result.Failure(id, options.HostAlias, string(risk), options.DryRun, "command_not_allowed", "command is not in this host's reviewed read allowlist"))
		}
	}
	if options.Agent && risk != classify.Read {
		return finish(options, result.Failure(id, options.HostAlias, string(risk), options.DryRun, "agent_write_denied", "agent execution is limited to reviewed read commands; request a human approval for writes"))
	}
	if risk == classify.Write {
		if !host.AllowsWriteCommand(options.Command) {
			return finish(options, result.Failure(id, options.HostAlias, string(risk), options.DryRun, "command_not_allowed", "command is not in this host's reviewed write allowlist"))
		}
		if options.ApprovalID == "" {
			return finish(options, result.Failure(id, options.HostAlias, string(risk), options.DryRun, "approval_required", "reviewed write commands require a human approval"))
		}
		key, keyErr := config.ApprovalKey(options.ConfigPath)
		if keyErr != nil {
			return finish(options, result.Failure(id, options.HostAlias, string(risk), options.DryRun, "approval_unavailable", keyErr.Error()))
		}
		if err := approval.Consume(approval.Directory(options.AuditPath), options.ApprovalID, options.HostAlias, options.Command, string(risk), key); err != nil {
			return finish(options, result.Failure(id, options.HostAlias, string(risk), options.DryRun, "approval_invalid", err.Error()))
		}
	} else if risk != classify.Read {
		return finish(options, result.Failure(id, options.HostAlias, string(risk), options.DryRun, "risk_denied", "destructive and privileged commands are not available in this version"))
	}
	if options.DryRun {
		response := result.Response{Version: result.Version, OK: true, ExecutionID: id, Host: options.HostAlias, Risk: string(risk), DryRun: true, StartedAt: time.Now().UTC(), CompletedAt: time.Now().UTC()}
		return finish(options, response)
	}
	ctx, cancel := context.WithTimeout(context.Background(), options.Timeout)
	defer cancel()
	started := time.Now().UTC()
	output, err := sshclient.Run(ctx, host, options.Command, options.MaxOutputBytes)
	completed := time.Now().UTC()
	code := output.ExitCode
	response := result.Response{Version: result.Version, OK: err == nil && code == 0, ExecutionID: id, Host: options.HostAlias, Risk: string(risk), StartedAt: started, CompletedAt: completed, Stdout: output.Stdout, Stderr: output.Stderr, ExitCode: &code, OutputTruncated: output.Truncated}
	if err != nil {
		response.Error = &result.Error{Code: errorCode(err), Message: err.Error()}
	}
	return finish(options, response)
}

// CheckHost verifies a registered host's pinned key without authentication or
// remote execution, then records the attempt in the shared audit chain.
func CheckHost(options HostCheckOptions) result.Response {
	id := executionID()
	if strings.TrimSpace(options.HostAlias) == "" {
		return finishHostCheck(options, result.Failure(id, options.HostAlias, string(classify.Read), false, "invalid_arguments", "host is required"))
	}
	host, err := config.Load(options.ConfigPath, options.HostAlias)
	if err != nil {
		return finishHostCheck(options, result.Failure(id, options.HostAlias, string(classify.Read), false, "invalid_config", err.Error()))
	}
	started := time.Now().UTC()
	_, err = sshclient.VerifyHostKey(host, options.Timeout)
	completed := time.Now().UTC()
	response := result.Response{Version: result.Version, OK: err == nil, ExecutionID: id, Host: options.HostAlias, Risk: string(classify.Read), StartedAt: started, CompletedAt: completed}
	if err != nil {
		response.Error = &result.Error{Code: "host_key_check_failed", Message: err.Error()}
	}
	return finishHostCheck(options, response)
}

func finish(options Options, response result.Response) result.Response {
	code := ""
	if response.Error != nil {
		code = response.Error.Code
	}
	if err := audit.Append(options.AuditPath, audit.Entry{ExecutionID: response.ExecutionID, Event: "execution", At: response.CompletedAt, Host: response.Host, Command: options.Command, Risk: response.Risk, DryRun: response.DryRun, OK: response.OK, ErrorCode: code}); err != nil {
		response.Warnings = append(response.Warnings, "audit append failed: "+err.Error())
		if response.OK {
			response.OK = false
			response.Error = &result.Error{Code: "audit_failed", Message: "execution completed but could not be recorded in the audit chain"}
		}
	}
	return response
}

func finishHostCheck(options HostCheckOptions, response result.Response) result.Response {
	code := ""
	if response.Error != nil {
		code = response.Error.Code
	}
	if err := audit.Append(options.AuditPath, audit.Entry{ExecutionID: response.ExecutionID, Event: "host_key_checked", At: response.CompletedAt, Host: response.Host, Command: "host_key_check", Risk: response.Risk, OK: response.OK, ErrorCode: code}); err != nil {
		response.Warnings = append(response.Warnings, "audit append failed: "+err.Error())
		if response.OK {
			response.OK = false
			response.Error = &result.Error{Code: "audit_failed", Message: "host key check completed but could not be recorded in the audit chain"}
		}
	}
	return response
}

func errorCode(err error) string {
	if err == context.DeadlineExceeded {
		return "timeout"
	}
	return "ssh_execution_failed"
}
func executionID() string {
	bytes := make([]byte, 8)
	if _, err := rand.Read(bytes); err != nil {
		return "exec-unknown"
	}
	return "exec-" + hex.EncodeToString(bytes)
}
