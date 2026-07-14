// Package mcpserver provides a minimal MCP stdio surface over lazyssh's shared execution core.
package mcpserver

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"time"

	"github.com/example/lazyssh/internal/app"
	"github.com/example/lazyssh/internal/approval"
	"github.com/example/lazyssh/internal/audit"
	"github.com/example/lazyssh/internal/classify"
	"github.com/example/lazyssh/internal/config"
)

type Options struct {
	ConfigPath     string
	AuditPath      string
	Timeout        time.Duration
	MaxOutputBytes int
}

type request struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params"`
}

type response struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  any             `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

// Serve consumes one JSON-RPC request per line and writes one response per request.
// It intentionally keeps stdout reserved for JSON-RPC transport.
func Serve(scanner *bufio.Scanner, output io.Writer, options Options) {
	scanner.Buffer(make([]byte, 64*1024), 4*1024*1024)
	encoder := json.NewEncoder(output)
	for scanner.Scan() {
		var req request
		if err := json.Unmarshal(scanner.Bytes(), &req); err != nil {
			_ = encoder.Encode(response{JSONRPC: "2.0", ID: json.RawMessage("null"), Error: &rpcError{Code: -32700, Message: "parse error"}})
			continue
		}
		if len(req.ID) == 0 { // Notification: MCP does not expect a response.
			continue
		}
		_ = encoder.Encode(handle(req, options))
	}
}

func handle(req request, options Options) response {
	base := response{JSONRPC: "2.0", ID: req.ID}
	switch req.Method {
	case "initialize":
		return withResult(base, map[string]any{
			"protocolVersion": "2025-03-26",
			"capabilities":    map[string]any{"tools": map[string]any{}},
			"serverInfo":      map[string]string{"name": "lazyssh", "version": "0.1.0"},
		})
	case "ping":
		return withResult(base, map[string]any{})
	case "tools/list":
		return withResult(base, map[string]any{"tools": []any{readTool(), listHostsTool(), doctorTool(), checkHostTool(), requestApprovalTool()}})
	case "tools/call":
		return callTool(base, req.Params, options)
	default:
		base.Error = &rpcError{Code: -32601, Message: "method not found"}
		return base
	}
}

func withResult(response response, value any) response { response.Result = value; return response }

func readTool() map[string]any {
	return map[string]any{
		"name":        "lazyssh_execute_read",
		"description": "Execute one non-interactive, read-only command on a registered SSH host. Write, destructive, privileged, unknown, and composed shell commands are denied.",
		"inputSchema": map[string]any{
			"type":                 "object",
			"additionalProperties": false,
			"required":             []string{"host", "command"},
			"properties": map[string]any{
				"host":    map[string]string{"type": "string", "description": "Registered SSH host alias."},
				"command": map[string]string{"type": "string", "description": "Single read-only remote command."},
				"dry_run": map[string]string{"type": "boolean", "description": "Validate policy and configuration without connecting."},
			},
		},
	}
}

func callTool(base response, raw json.RawMessage, options Options) response {
	var params struct {
		Name      string `json:"name"`
		Arguments struct {
			Host    string `json:"host"`
			Command string `json:"command"`
			DryRun  bool   `json:"dry_run"`
		} `json:"arguments"`
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&params); err != nil {
		base.Error = &rpcError{Code: -32602, Message: "invalid tool arguments"}
		return base
	}
	if params.Name != "lazyssh_execute_read" {
		if params.Name == "lazyssh_list_hosts" {
			summaries, err := config.Summaries(options.ConfigPath)
			if err != nil {
				return toolResult(base, map[string]string{"code": "invalid_config", "message": err.Error()}, true)
			}
			return toolResult(base, summaries, false)
		}
		if params.Name == "lazyssh_doctor" {
			report := config.Doctor(options.ConfigPath, true)
			return toolResult(base, report, !report.OK)
		}
		if params.Name == "lazyssh_check_host" {
			result := app.CheckHost(app.HostCheckOptions{HostAlias: params.Arguments.Host, ConfigPath: options.ConfigPath, AuditPath: options.AuditPath, Timeout: options.Timeout})
			return toolResult(base, result, !result.OK)
		}
		if params.Name == "lazyssh_request_write_approval" {
			host, err := config.Load(options.ConfigPath, params.Arguments.Host)
			if err != nil || classify.Command(params.Arguments.Command) != classify.Write || !host.AllowsWriteCommand(params.Arguments.Command) {
				return toolResult(base, map[string]string{"code": "command_not_allowed", "message": "approval requests are limited to reviewed write commands"}, true)
			}
			request, err := approval.Create(approval.Directory(options.AuditPath), params.Arguments.Host, params.Arguments.Command, string(classify.Write), 10*time.Minute)
			if err != nil {
				return toolResult(base, map[string]string{"code": "approval_unavailable", "message": err.Error()}, true)
			}
			if err := audit.Append(options.AuditPath, audit.Entry{ExecutionID: request.ID, Event: "approval_requested", At: request.CreatedAt, Host: request.Host, Command: "command_hash=" + request.CommandHash, Risk: request.Risk, OK: true}); err != nil {
				message := "approval request could not be recorded in the audit chain"
				if cleanupErr := approval.Delete(approval.Directory(options.AuditPath), request.ID); cleanupErr != nil {
					message += "; inactive request retained for local cleanup"
				}
				return toolResult(base, map[string]string{"code": "audit_failed", "message": message}, true)
			}
			active, err := approval.Activate(approval.Directory(options.AuditPath), request.ID)
			if err != nil {
				message := "approval request was audited but could not be activated"
				if cleanupErr := approval.Delete(approval.Directory(options.AuditPath), request.ID); cleanupErr != nil {
					message += "; inactive request retained for local cleanup"
				}
				return toolResult(base, map[string]string{"code": "approval_unavailable", "message": message}, true)
			}
			return toolResult(base, active, false)
		}
		return toolResult(base, map[string]string{"code": "unknown_tool", "message": "tool is not available"}, true)
	}
	result := app.Execute(app.Options{HostAlias: params.Arguments.Host, Command: params.Arguments.Command, ConfigPath: options.ConfigPath, AuditPath: options.AuditPath, Timeout: options.Timeout, MaxOutputBytes: options.MaxOutputBytes, Agent: true, DryRun: params.Arguments.DryRun})
	return toolResult(base, result, !result.OK)
}

func requestApprovalTool() map[string]any {
	return map[string]any{
		"name":        "lazyssh_request_write_approval",
		"description": "Create a 10-minute request for a reviewed write command. This does not execute or approve anything; a human must approve it from a separate interactive TTY with an approval key.",
		"inputSchema": map[string]any{"type": "object", "additionalProperties": false, "required": []string{"host", "command"}, "properties": map[string]any{
			"host":    map[string]string{"type": "string", "description": "Registered host alias."},
			"command": map[string]string{"type": "string", "description": "Exact reviewed write command."},
		}},
	}
}

func listHostsTool() map[string]any {
	return map[string]any{
		"name":        "lazyssh_list_hosts",
		"description": "List registered SSH host aliases, non-sensitive environment labels, and whether each has an explicit read allowlist required for agent execution. It does not expose addresses, users, host keys, or credential references.",
		"inputSchema": map[string]any{"type": "object", "additionalProperties": false, "properties": map[string]any{}},
	}
}

func doctorTool() map[string]any {
	return map[string]any{
		"name":        "lazyssh_doctor",
		"description": "Check local MCP readiness without opening an SSH connection or exposing endpoints, fingerprints, key paths, or secret values.",
		"inputSchema": map[string]any{"type": "object", "additionalProperties": false, "properties": map[string]any{}},
	}
}

func checkHostTool() map[string]any {
	return map[string]any{
		"name":        "lazyssh_check_host",
		"description": "Verify a registered host's pinned SSH host key without authentication, a shell, or remote command execution.",
		"inputSchema": map[string]any{"type": "object", "additionalProperties": false, "required": []string{"host"}, "properties": map[string]any{
			"host": map[string]string{"type": "string", "description": "Registered SSH host alias."},
		}},
	}
}

func toolResult(base response, value any, isError bool) response {
	encoded, err := json.Marshal(value)
	if err != nil {
		base.Error = &rpcError{Code: -32603, Message: fmt.Sprintf("encode tool result: %v", err)}
		return base
	}
	return withResult(base, map[string]any{"content": []map[string]string{{"type": "text", "text": string(encoded)}}, "isError": isError})
}
