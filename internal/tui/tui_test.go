package tui

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/charmbracelet/bubbles/textinput"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/example/lazyssh/internal/audit"
	"github.com/example/lazyssh/internal/config"
	"github.com/example/lazyssh/internal/sshclient"
)

func TestRequestApprovalIsAudited(t *testing.T) {
	directory := t.TempDir()
	configPath := filepath.Join(directory, "config.yaml")
	configData := []byte("hosts:\n  staging:\n    address: host.example\n    user: operator\n    host_key_sha256: SHA256:abc\n    private_key_ref: env:TEST_KEY\n    allowed_write_commands: [\"systemctl reload nginx\"]\n")
	if err := os.WriteFile(configPath, configData, 0600); err != nil {
		t.Fatal(err)
	}
	command := textinput.New()
	command.SetValue("systemctl reload nginx")
	auditPath := filepath.Join(directory, "audit.jsonl")
	initial := model{options: Options{ConfigPath: configPath, AuditPath: auditPath}, hosts: []config.Summary{{Alias: "staging"}}, command: command}
	updated, _ := initial.requestApproval()
	result, ok := updated.(model)
	if !ok || result.pending == nil {
		t.Fatalf("approval request was not created: %#v", updated)
	}
	if report := audit.Verify(auditPath); !report.OK || report.Entries != 1 {
		t.Fatalf("approval request was not audited: %#v", report)
	}
}

func TestSaveHostRegistersServerInInventory(t *testing.T) {
	directory := t.TempDir()
	configPath := filepath.Join(directory, "config.yaml")
	inputs := newHostInputs()
	for index, value := range []string{"new-server", "host.example", "operator", "22", "staging", "SHA256:abc", "C:/keys/id_ed25519"} {
		inputs[index].SetValue(value)
	}
	initial := model{options: Options{ConfigPath: configPath}, hostInputs: inputs}
	updated, _ := initial.saveHost()
	result, ok := updated.(model)
	if !ok || result.addHostMode || len(result.hosts) != 1 || result.hosts[0].Alias != "new-server" {
		t.Fatalf("host was not registered in TUI inventory: %#v", updated)
	}
	if _, err := config.Load(configPath, "new-server"); err != nil {
		t.Fatal(err)
	}
}

func TestRemoveHostRequiresExactAliasAndKeepsRemoteOutOfScope(t *testing.T) {
	directory := t.TempDir()
	configPath := filepath.Join(directory, "config.yaml")
	first := config.Host{Address: "one.example", User: "operator", HostKeySHA256: "SHA256:one", PrivateKey: "one"}
	second := config.Host{Address: "two.example", User: "operator", HostKeySHA256: "SHA256:two", PrivateKey: "two"}
	if err := config.RegisterHost(configPath, "one", first); err != nil {
		t.Fatal(err)
	}
	if err := config.RegisterHost(configPath, "two", second); err != nil {
		t.Fatal(err)
	}
	input := textinput.New()
	input.SetValue("one")
	initial := model{options: Options{ConfigPath: configPath}, hosts: []config.Summary{{Alias: "one"}, {Alias: "two"}}, removeMode: true, removeInput: input}
	updated, _ := initial.updateRemoveHost(tea.KeyMsg{Type: tea.KeyEnter})
	result, ok := updated.(model)
	if !ok || len(result.hosts) != 1 || result.hosts[0].Alias != "two" {
		t.Fatalf("host was not removed from inventory: %#v", updated)
	}
	if _, err := config.Load(configPath, "one"); err == nil {
		t.Fatal("removed host still exists in config")
	}
}

func TestDashboardViewShowsInventoryContextAndActivity(t *testing.T) {
	command := textinput.New()
	command.SetValue("uptime")
	dashboard := model{
		hosts:        []config.Summary{{Alias: "server", Environment: "prod", AgentReadReady: true}},
		selectedHost: config.Host{Address: "host.example", User: "operator", Port: 22, AllowedReadCommands: []string{"uptime"}},
		command:      command,
		message:      "Ready.",
		width:        100,
	}
	view := dashboard.View()
	for _, value := range []string{"SERVER INVENTORY", "SELECTED SERVER", "ACTIVITY", "server", "operator@host.example:22"} {
		if !strings.Contains(view, value) {
			t.Fatalf("dashboard is missing %q: %s", value, view)
		}
	}
}

func TestEmptyDashboardGuidesBootstrapWithoutPanicking(t *testing.T) {
	command := textinput.New()
	dashboard := model{command: command, message: "No registered hosts.", width: 100}
	view := dashboard.View()
	for _, value := range []string{"No registered servers", "Press b", "No server selected", "host: none"} {
		if !strings.Contains(view, value) {
			t.Fatalf("empty dashboard is missing %q: %s", value, view)
		}
	}
}

func TestEmptyDashboardDoesNotAttemptExecution(t *testing.T) {
	command := textinput.New()
	command.SetValue("uptime")
	initial := model{command: command}
	updated, _ := initial.executeWithApproval("")
	result, ok := updated.(model)
	if !ok || result.running || result.message != "Register or bootstrap a host first." {
		t.Fatalf("empty dashboard attempted execution: %#v", updated)
	}
}

func TestBootstrapRequiresExplicitFirstUseTrust(t *testing.T) {
	inputs := newBootstrapInputs()
	for index, value := range []string{"new-server", "host.example", "root", "password"} {
		inputs[index].SetValue(value)
	}
	trustInput := textinput.New()
	initial := model{options: Options{ConfigPath: filepath.Join(t.TempDir(), "config.yaml")}, bootstrapMode: true, bootstrapInputs: inputs, trustInput: trustInput}
	updated, _ := initial.updateBootstrap(tea.KeyMsg{Type: tea.KeyEnter})
	result, ok := updated.(model)
	if !ok || result.bootstrapMode || result.trustMode || !result.running || len(result.bootstrapValues) != 4 {
		t.Fatalf("bootstrap did not start host-key inspection: %#v", updated)
	}
	updated, _ = result.Update(bootstrapFingerprintDone{fingerprint: sshclient.HostFingerprint{SHA256: "SHA256:presented"}})
	result, ok = updated.(model)
	if !ok || !result.trustMode || result.bootstrapKey != "SHA256:presented" {
		t.Fatalf("bootstrap did not require trust confirmation after fingerprint inspection: %#v", updated)
	}
}

func TestPolicyEditorAddsExactReadCommand(t *testing.T) {
	directory := t.TempDir()
	configPath := filepath.Join(directory, "config.yaml")
	host := config.Host{Address: "host.example", User: "operator", HostKeySHA256: "SHA256:abc", PrivateKey: "key", AllowedReadCommands: []string{"uptime"}}
	if err := config.RegisterHost(configPath, "server", host); err != nil {
		t.Fatal(err)
	}
	input := textinput.New()
	input.SetValue("df -h")
	initial := model{options: Options{ConfigPath: configPath}, hosts: []config.Summary{{Alias: "server", AgentReadReady: true}}, selectedHost: host, policyMode: true, policyInput: input}
	updated, _ := initial.changeReadPolicy(false)
	result, ok := updated.(model)
	if !ok || len(result.selectedHost.AllowedReadCommands) != 2 {
		t.Fatalf("read policy was not updated: %#v", updated)
	}
	stored, err := config.Load(configPath, "server")
	if err != nil || !strings.Contains(strings.Join(stored.AllowedReadCommands, " "), "df -h") {
		t.Fatalf("read policy was not saved: %#v, %v", stored, err)
	}
}

func TestEditHostPreservesExistingPolicies(t *testing.T) {
	directory := t.TempDir()
	configPath := filepath.Join(directory, "config.yaml")
	host := config.Host{Address: "old.example", User: "operator", Port: 2222, HostKeySHA256: "SHA256:abc", PrivateKey: "old-key", AllowedReadCommands: []string{"uptime"}, AllowedWriteCommands: []string{"systemctl reload nginx"}}
	if err := config.RegisterHost(configPath, "server", host); err != nil {
		t.Fatal(err)
	}
	inputs := newHostInputs()
	for index, value := range []string{"server", "new.example", "deploy", "2200", "production", "SHA256:def", "new-key"} {
		inputs[index].SetValue(value)
	}
	initial := model{options: Options{ConfigPath: configPath}, hosts: []config.Summary{{Alias: "server"}}, selectedHost: host, editHostMode: true, hostInputs: inputs}
	updated, _ := initial.saveHost()
	result, ok := updated.(model)
	if !ok || result.editHostMode {
		t.Fatalf("host editor did not complete: %#v", updated)
	}
	stored, err := config.Load(configPath, "server")
	if err != nil || stored.Address != "new.example" || stored.Port != 2200 || stored.Environment != "production" || len(stored.AllowedReadCommands) != 1 || len(stored.AllowedWriteCommands) != 1 {
		t.Fatalf("host edit did not preserve policy: %#v, %v", stored, err)
	}
}

func TestEditHostPreservesNonPathCredentials(t *testing.T) {
	tests := []struct {
		name string
		host config.Host
	}{
		{"private-key-ref", config.Host{Address: "old.example", User: "operator", HostKeySHA256: "SHA256:abc", PrivateKeyRef: "env:KEY", Certificate: "certificate.pub"}},
		{"password-ref", config.Host{Address: "old.example", User: "operator", HostKeySHA256: "SHA256:abc", PasswordRef: "env:PASSWORD"}},
		{"ssh-agent", config.Host{Address: "old.example", User: "operator", HostKeySHA256: "SHA256:abc", SSHAgent: true}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			configPath := filepath.Join(t.TempDir(), "config.yaml")
			if err := config.RegisterHost(configPath, "server", test.host); err != nil {
				t.Fatal(err)
			}
			inputs := newHostInputs()
			for index, value := range []string{"server", "new.example", "deploy", "2200", "production", "SHA256:def", ""} {
				inputs[index].SetValue(value)
			}
			initial := model{options: Options{ConfigPath: configPath}, hosts: []config.Summary{{Alias: "server"}}, selectedHost: test.host, editHostMode: true, hostInputs: inputs}
			updated, _ := initial.saveHost()
			result := updated.(model)
			if result.editHostMode {
				t.Fatalf("host editor did not complete: %#v", result)
			}
			stored, err := config.Load(configPath, "server")
			if err != nil || stored.PrivateKeyRef != test.host.PrivateKeyRef || stored.PasswordRef != test.host.PasswordRef || stored.SSHAgent != test.host.SSHAgent || stored.Certificate != test.host.Certificate {
				t.Fatalf("credential settings were changed: %#v, %v", stored, err)
			}
		})
	}
}

func TestRunningDashboardDoesNotChangeSelectedHost(t *testing.T) {
	initial := model{hosts: []config.Summary{{Alias: "one"}, {Alias: "two"}}, selectedHost: config.Host{Address: "one"}, running: true}
	updated, _ := initial.Update(tea.KeyMsg{Type: tea.KeyDown})
	result := updated.(model)
	if result.selected != 0 || !strings.Contains(result.message, "selection is locked") {
		t.Fatalf("running dashboard changed selection: %#v", result)
	}
}

func TestAuditViewerLoadsVerifiedRecentEntries(t *testing.T) {
	auditPath := filepath.Join(t.TempDir(), "audit.jsonl")
	if err := audit.Append(auditPath, audit.Entry{ExecutionID: "entry", At: time.Now().UTC(), Host: "server", Command: "uptime", Risk: "read", OK: true}); err != nil {
		t.Fatal(err)
	}
	initial := model{options: Options{AuditPath: auditPath}}
	updated, _ := initial.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'l'}})
	result, ok := updated.(model)
	if !ok || !result.auditMode || len(result.auditEntries) != 1 {
		t.Fatalf("audit viewer did not load entries: %#v", updated)
	}
}
