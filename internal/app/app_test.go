package app

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/example/lazyssh/internal/audit"
)

func TestExecuteRejectsReadCommandOutsideHostAllowlist(t *testing.T) {
	dir := t.TempDir()
	configPath := filepath.Join(dir, "config.yaml")
	config := "hosts:\n  prod:\n    address: example.com\n    user: ops\n    host_key_sha256: SHA256:placeholder\n    private_key: key\n    allowed_read_commands:\n      - df -h\n"
	if err := os.WriteFile(configPath, []byte(config), 0600); err != nil {
		t.Fatal(err)
	}
	response := Execute(Options{HostAlias: "prod", Command: "ps", ConfigPath: configPath, AuditPath: filepath.Join(dir, "audit.jsonl")})
	if response.Error == nil || response.Error.Code != "command_not_allowed" {
		t.Fatalf("expected allowlist rejection, got %#v", response.Error)
	}
}

func TestExecuteRequiresApprovalForReviewedWrite(t *testing.T) {
	dir := t.TempDir()
	configPath := filepath.Join(dir, "config.yaml")
	config := "hosts:\n  prod:\n    address: example.com\n    user: ops\n    host_key_sha256: SHA256:placeholder\n    private_key: key\n    allowed_write_commands:\n      - systemctl reload nginx\n"
	if err := os.WriteFile(configPath, []byte(config), 0600); err != nil {
		t.Fatal(err)
	}
	response := Execute(Options{HostAlias: "prod", Command: "systemctl reload nginx", ConfigPath: configPath, AuditPath: filepath.Join(dir, "audit.jsonl")})
	if response.Error == nil || response.Error.Code != "approval_required" {
		t.Fatalf("expected approval requirement, got %#v", response.Error)
	}
}

func TestExecuteFailsClosedWhenAuditCannotBeWritten(t *testing.T) {
	dir := t.TempDir()
	configPath := filepath.Join(dir, "config.yaml")
	config := "hosts:\n  dev:\n    address: example.com\n    user: ops\n    host_key_sha256: SHA256:placeholder\n    private_key: key\n"
	if err := os.WriteFile(configPath, []byte(config), 0600); err != nil {
		t.Fatal(err)
	}
	blocked := filepath.Join(dir, "not-a-directory")
	if err := os.WriteFile(blocked, []byte("x"), 0600); err != nil {
		t.Fatal(err)
	}
	response := Execute(Options{HostAlias: "dev", Command: "df -h", ConfigPath: configPath, AuditPath: filepath.Join(blocked, "audit.jsonl"), DryRun: true})
	if response.Error == nil || response.Error.Code != "audit_failed" {
		t.Fatalf("expected audit failure, got %#v", response.Error)
	}
}

func TestAgentRequiresExplicitReadAllowlist(t *testing.T) {
	dir := t.TempDir()
	configPath := filepath.Join(dir, "config.yaml")
	config := "hosts:\n  prod:\n    address: example.com\n    user: ops\n    host_key_sha256: SHA256:placeholder\n    private_key: key\n"
	if err := os.WriteFile(configPath, []byte(config), 0600); err != nil {
		t.Fatal(err)
	}
	response := Execute(Options{HostAlias: "prod", Command: "df -h", ConfigPath: configPath, AuditPath: filepath.Join(dir, "audit.jsonl"), DryRun: true, Agent: true})
	if response.Error == nil || response.Error.Code != "command_not_allowed" {
		t.Fatalf("expected agent allowlist requirement, got %#v", response.Error)
	}
}

func TestAgentCannotExecuteWrite(t *testing.T) {
	dir := t.TempDir()
	configPath := filepath.Join(dir, "config.yaml")
	config := "hosts:\n  staging:\n    address: host.example\n    user: operator\n    host_key_sha256: SHA256:abc\n    private_key: key\n    allowed_write_commands: [\"systemctl reload nginx\"]\n"
	if err := os.WriteFile(configPath, []byte(config), 0600); err != nil {
		t.Fatal(err)
	}
	response := Execute(Options{HostAlias: "staging", Command: "systemctl reload nginx", ConfigPath: configPath, AuditPath: filepath.Join(dir, "audit.jsonl"), DryRun: true, Agent: true})
	if response.Error == nil || response.Error.Code != "agent_write_denied" {
		t.Fatalf("expected agent write denial, got %#v", response.Error)
	}
}

func TestAgentCannotUsePasswordAuthentication(t *testing.T) {
	dir := t.TempDir()
	configPath := filepath.Join(dir, "config.yaml")
	config := "hosts:\n  staging:\n    address: host.example\n    user: operator\n    host_key_sha256: SHA256:abc\n    password_ref: env:TEST_PASSWORD\n    allowed_read_commands: [\"df -h\"]\n"
	if err := os.WriteFile(configPath, []byte(config), 0600); err != nil {
		t.Fatal(err)
	}
	response := Execute(Options{HostAlias: "staging", Command: "df -h", ConfigPath: configPath, AuditPath: filepath.Join(dir, "audit.jsonl"), DryRun: true, Agent: true})
	if response.Error == nil || response.Error.Code != "agent_password_auth_denied" {
		t.Fatalf("expected agent password denial, got %#v", response.Error)
	}
}

func TestCheckHostAuditsConfigurationFailure(t *testing.T) {
	dir := t.TempDir()
	auditPath := filepath.Join(dir, "audit.jsonl")
	response := CheckHost(HostCheckOptions{HostAlias: "missing", ConfigPath: filepath.Join(dir, "missing.yaml"), AuditPath: auditPath})
	if response.Error == nil || response.Error.Code != "invalid_config" {
		t.Fatalf("expected invalid config response, got %#v", response.Error)
	}
	if report := audit.Verify(auditPath); !report.OK || report.Entries != 1 {
		t.Fatalf("host check was not audited: %#v", report)
	}
}
