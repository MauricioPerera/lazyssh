package mcpserver

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/example/lazyssh/internal/audit"
)

func TestToolsList(t *testing.T) {
	response := handle(request{JSONRPC: "2.0", ID: json.RawMessage("1"), Method: "tools/list"}, Options{})
	if response.Error != nil {
		t.Fatalf("unexpected error: %v", response.Error)
	}
	encoded, err := json.Marshal(response.Result)
	if err != nil {
		t.Fatal(err)
	}
	if string(encoded) == "" {
		t.Fatal("tools result was empty")
	}
	if !strings.Contains(string(encoded), "lazyssh_check_host") {
		t.Fatal("host check tool was not advertised")
	}
}

func TestMCPApprovalRequestIsAudited(t *testing.T) {
	directory := t.TempDir()
	configPath := filepath.Join(directory, "config.yaml")
	configData := []byte("hosts:\n  staging:\n    address: host.example\n    user: operator\n    host_key_sha256: SHA256:abc\n    private_key_ref: env:TEST_KEY\n    allowed_write_commands: [\"systemctl reload nginx\"]\n")
	if err := os.WriteFile(configPath, configData, 0600); err != nil {
		t.Fatal(err)
	}
	auditPath := filepath.Join(directory, "audit.jsonl")
	request := request{JSONRPC: "2.0", ID: json.RawMessage("1"), Method: "tools/call", Params: json.RawMessage(`{"name":"lazyssh_request_write_approval","arguments":{"host":"staging","command":"systemctl reload nginx"}}`)}
	response := handle(request, Options{ConfigPath: configPath, AuditPath: auditPath})
	if response.Error != nil {
		t.Fatalf("unexpected rpc error: %#v", response.Error)
	}
	report := audit.Verify(auditPath)
	if !report.OK || report.Entries != 1 {
		t.Fatalf("approval request was not audited: %#v", report)
	}
}

func TestUnknownToolReturnsToolError(t *testing.T) {
	response := handle(request{JSONRPC: "2.0", ID: json.RawMessage("1"), Method: "tools/call", Params: json.RawMessage(`{"name":"nope","arguments":{}}`)}, Options{})
	if response.Error != nil || response.Result == nil {
		t.Fatal("expected a tool-level error result")
	}
}

func TestToolArgumentsRejectUnknownFields(t *testing.T) {
	response := handle(request{JSONRPC: "2.0", ID: json.RawMessage("1"), Method: "tools/call", Params: json.RawMessage(`{"name":"lazyssh_execute_read","arguments":{"host":"staging","command":"df -h","unexpected":true}}`)}, Options{})
	if response.Error == nil || response.Error.Code != -32602 {
		t.Fatalf("expected invalid-arguments RPC error, got %#v", response)
	}
}
