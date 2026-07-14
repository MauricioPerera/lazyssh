package config

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
)

func TestHostValidation(t *testing.T) {
	valid := Host{Address: "example.com", User: "ops", HostKeySHA256: "SHA256:abc", PrivateKey: "key"}
	if err := valid.Validate(); err != nil {
		t.Fatalf("valid host rejected: %v", err)
	}
	valid.PrivateKeyRef = "env:KEY"
	if err := valid.Validate(); err == nil {
		t.Fatal("two credential sources should be rejected")
	}
	valid.PrivateKey = ""
	valid.PrivateKeyRef = "file:key"
	if err := valid.Validate(); err == nil {
		t.Fatal("non-env key reference should be rejected")
	}
	valid.PrivateKeyRef = ""
	valid.PasswordRef = "env:TEST_PASSWORD"
	if err := valid.Validate(); err != nil {
		t.Fatalf("password reference rejected: %v", err)
	}
	t.Setenv("TEST_PASSWORD", "secret")
	if password, err := valid.Password(); err != nil || password != "secret" {
		t.Fatalf("password reference was not resolved: %q, %v", password, err)
	}
}

func TestAliasesAreSorted(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	data := []byte("hosts:\n  zebra:\n    address: z\n    user: u\n    host_key_sha256: SHA256:z\n    private_key: key\n  alpha:\n    address: a\n    user: u\n    host_key_sha256: SHA256:a\n    private_key: key\n")
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	aliases, err := Aliases(path)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(aliases, []string{"alpha", "zebra"}) {
		t.Fatalf("unexpected aliases: %#v", aliases)
	}
}

func TestAllowsReadCommand(t *testing.T) {
	host := Host{AllowedReadCommands: []string{"df -h", "systemctl status nginx"}}
	if !host.AllowsReadCommand("df -h") {
		t.Fatal("reviewed command should be allowed")
	}
	if host.AllowsReadCommand("df -h /var") {
		t.Fatal("command variants should require review")
	}
}

func TestSummariesExposeAgentReadinessOnly(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	data := []byte("hosts:\n  ready:\n    address: host.example\n    user: operator\n    host_key_sha256: SHA256:abc\n    private_key: key\n    allowed_read_commands: [\"df -h\"]\n  local-only:\n    address: other.example\n    user: operator\n    host_key_sha256: SHA256:def\n    private_key: key\n")
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	summaries, err := Summaries(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(summaries) != 2 || summaries[0].Alias != "local-only" || summaries[0].AgentReadReady || !summaries[1].AgentReadReady {
		t.Fatalf("unexpected agent summaries: %#v", summaries)
	}
}

func TestHostSupportsSSHAgentButNotConflictingCredentials(t *testing.T) {
	host := Host{Address: "example.com", User: "ops", HostKeySHA256: "SHA256:abc", SSHAgent: true}
	if err := host.Validate(); err != nil {
		t.Fatalf("ssh agent host rejected: %v", err)
	}
	host.PrivateKey = "key"
	if err := host.Validate(); err == nil {
		t.Fatal("conflicting credential sources should be rejected")
	}
}

func TestDoctorReportsLocalAgentReadinessWithoutSecrets(t *testing.T) {
	t.Setenv("LAZYSSH_KEY", "not-a-real-key")
	path := filepath.Join(t.TempDir(), "config.yaml")
	data := []byte("hosts:\n  complete:\n    address: host.example\n    user: operator\n    host_key_sha256: SHA256:abc\n    private_key_ref: env:LAZYSSH_KEY\n    allowed_read_commands: [\"df -h\"]\n  missing-policy:\n    address: host.example\n    user: operator\n    host_key_sha256: SHA256:def\n    private_key_ref: env:LAZYSSH_KEY\n")
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	report := Doctor(path, true)
	if report.OK || len(report.Hosts) != 2 {
		t.Fatalf("unexpected report: %#v", report)
	}
	if !report.Hosts[0].Valid || !report.Hosts[0].CredentialAvailable || !report.Hosts[0].AgentReadPolicyReady {
		t.Fatalf("complete host was not ready: %#v", report.Hosts[0])
	}
	if report.Hosts[1].Issue != "agent use requires allowed_read_commands" {
		t.Fatalf("unexpected agent policy issue: %#v", report.Hosts[1])
	}
}

func TestInitWritesTemplateWithoutOverwriting(t *testing.T) {
	path := filepath.Join(t.TempDir(), "nested", "config.yaml")
	if err := Init(path); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), "replace-with-verified-fingerprint") {
		t.Fatalf("unexpected template: %s", data)
	}
	if err := Init(path); err == nil {
		t.Fatal("existing config was overwritten")
	}
}

func TestInitCreatesTemplateExactlyOnceConcurrently(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	results := make(chan error, 2)
	var group sync.WaitGroup
	for range 2 {
		group.Add(1)
		go func() {
			defer group.Done()
			results <- Init(path)
		}()
	}
	group.Wait()
	close(results)
	successes := 0
	for err := range results {
		if err == nil {
			successes++
		}
	}
	if successes != 1 {
		t.Fatalf("expected exactly one config initialization, got %d", successes)
	}
}

func TestRegisterHostCreatesAndRefusesToReplaceAlias(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	host := Host{Address: "host.example", User: "operator", HostKeySHA256: "SHA256:abc", PrivateKey: "key", AllowedReadCommands: []string{"uptime"}}
	if err := RegisterHost(path, "server", host); err != nil {
		t.Fatal(err)
	}
	registered, err := Load(path, "server")
	if err != nil || registered.Address != host.Address {
		t.Fatalf("host was not registered: %#v, %v", registered, err)
	}
	if err := RegisterHost(path, "server", host); err == nil {
		t.Fatal("existing host alias was replaced")
	}
}

func TestRemoveHostForgetsOnlyRequestedAlias(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	first := Host{Address: "one.example", User: "operator", HostKeySHA256: "SHA256:one", PrivateKey: "one"}
	second := Host{Address: "two.example", User: "operator", HostKeySHA256: "SHA256:two", PrivateKey: "two"}
	if err := RegisterHost(path, "one", first); err != nil {
		t.Fatal(err)
	}
	if err := RegisterHost(path, "two", second); err != nil {
		t.Fatal(err)
	}
	if err := RemoveHost(path, "one"); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path, "one"); err == nil {
		t.Fatal("removed host was still present")
	}
	if _, err := Load(path, "two"); err != nil {
		t.Fatal(err)
	}
}

func TestUpdateHostReplacesPolicyWithoutChangingAlias(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	host := Host{Address: "host.example", User: "operator", HostKeySHA256: "SHA256:abc", PrivateKey: "key", AllowedReadCommands: []string{"uptime"}}
	if err := RegisterHost(path, "server", host); err != nil {
		t.Fatal(err)
	}
	host.AllowedReadCommands = append(host.AllowedReadCommands, "df -h")
	if err := UpdateHost(path, "server", host); err != nil {
		t.Fatal(err)
	}
	updated, err := Load(path, "server")
	if err != nil || !reflect.DeepEqual(updated.AllowedReadCommands, []string{"uptime", "df -h"}) {
		t.Fatalf("policy was not updated: %#v, %v", updated, err)
	}
}
