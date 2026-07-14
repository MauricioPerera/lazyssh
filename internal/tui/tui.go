// Package tui provides the human-facing terminal surface over the shared lazyssh core.
package tui

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/charmbracelet/bubbles/textinput"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
	"github.com/example/lazyssh/internal/app"
	"github.com/example/lazyssh/internal/approval"
	"github.com/example/lazyssh/internal/audit"
	"github.com/example/lazyssh/internal/classify"
	"github.com/example/lazyssh/internal/config"
	"github.com/example/lazyssh/internal/result"
	"github.com/example/lazyssh/internal/sshclient"
)

type Options struct {
	ConfigPath, AuditPath string
	Timeout               time.Duration
	MaxOutputBytes        int
}

type model struct {
	options         Options
	hosts           []config.Summary
	selectedHost    config.Host
	selected        int
	command         textinput.Model
	approvalInput   textinput.Model
	hostInputs      []textinput.Model
	hostField       int
	removeInput     textinput.Model
	policyInput     textinput.Model
	auditEntries    []audit.Entry
	bootstrapInputs []textinput.Model
	bootstrapField  int
	trustInput      textinput.Model
	bootstrapValues []string
	bootstrapKey    string
	focusInput      bool
	approvalMode    bool
	addHostMode     bool
	editHostMode    bool
	removeMode      bool
	bootstrapMode   bool
	trustMode       bool
	policyMode      bool
	auditMode       bool
	width           int
	running         bool
	response        *result.Response
	pending         *approval.Request
	message         string
}

type executionDone struct{ response result.Response }
type hostCheckDone struct{ response result.Response }
type bootstrapDone struct {
	alias  string
	result sshclient.BootstrapResult
	err    error
}
type bootstrapFingerprintDone struct {
	fingerprint sshclient.HostFingerprint
	err         error
}

var (
	titleStyle   = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("12"))
	mutedStyle   = lipgloss.NewStyle().Foreground(lipgloss.Color("8"))
	errorStyle   = lipgloss.NewStyle().Foreground(lipgloss.Color("9"))
	successStyle = lipgloss.NewStyle().Foreground(lipgloss.Color("10"))
	panelStyle   = lipgloss.NewStyle().Border(lipgloss.RoundedBorder()).BorderForeground(lipgloss.Color("8")).Padding(1)
	activeStyle  = lipgloss.NewStyle().Foreground(lipgloss.Color("12")).Bold(true)
	labelStyle   = lipgloss.NewStyle().Foreground(lipgloss.Color("14"))
)

func Run(options Options) error {
	hosts, err := config.Summaries(options.ConfigPath)
	if err != nil && !os.IsNotExist(err) && !strings.Contains(err.Error(), "configuration contains no hosts") {
		return err
	}
	selectedHost := config.Host{}
	message := "Select a host, edit a command, then press Enter."
	if len(hosts) > 0 {
		selectedHost, err = config.Load(options.ConfigPath, hosts[0].Alias)
		if err != nil {
			return err
		}
	} else {
		hosts = []config.Summary{}
		message = "No registered hosts. Press b to bootstrap from password-only access or n to add a key-based host."
	}
	command := textinput.New()
	command.Placeholder = "df -h"
	command.SetValue("df -h")
	command.CharLimit = 4096
	command.Width = 68
	approvalInput := textinput.New()
	approvalInput.Placeholder = "approval request ID"
	approvalInput.Width = 48
	removeInput := textinput.New()
	removeInput.Placeholder = "type selected alias to confirm"
	removeInput.Width = 48
	trustInput := textinput.New()
	trustInput.Placeholder = "type TRUST to accept the first host key"
	trustInput.Width = 52
	policyInput := textinput.New()
	policyInput.Placeholder = "exact read command, e.g. systemctl status nginx"
	policyInput.Width = 64
	program := tea.NewProgram(model{options: options, hosts: hosts, selectedHost: selectedHost, command: command, approvalInput: approvalInput, removeInput: removeInput, trustInput: trustInput, policyInput: policyInput, hostInputs: newHostInputs(), bootstrapInputs: newBootstrapInputs(), message: message}, tea.WithAltScreen())
	_, err = program.Run()
	return err
}

func (m model) Init() tea.Cmd { return nil }

func (m model) Update(message tea.Msg) (tea.Model, tea.Cmd) {
	switch value := message.(type) {
	case tea.WindowSizeMsg:
		m.width = value.Width
		commandWidth := value.Width - 46
		if commandWidth < 36 {
			commandWidth = 36
		}
		m.command.Width = commandWidth
		return m, nil
	case tea.KeyMsg:
		if m.auditMode {
			if value.String() == "esc" || value.String() == "l" {
				m.auditMode = false
				m.message = "Audit viewer closed."
				return m, nil
			}
			if value.String() == "ctrl+c" || value.String() == "q" {
				return m, tea.Quit
			}
			return m, nil
		}
		if m.policyMode {
			return m.updatePolicy(value)
		}
		if m.bootstrapMode || m.trustMode {
			return m.updateBootstrap(value)
		}
		if m.addHostMode || m.editHostMode {
			return m.updateAddHost(value)
		}
		if m.removeMode {
			return m.updateRemoveHost(value)
		}
		if m.approvalMode {
			return m.updateApprovalInput(value)
		}
		if m.focusInput {
			switch value.String() {
			case "esc", "tab":
				m.focusInput = false
				m.command.Blur()
				return m, nil
			case "enter":
				return m.executeWithApproval("")
			case "ctrl+c", "q":
				return m, tea.Quit
			}
			var command tea.Cmd
			m.command, command = m.command.Update(value)
			return m, command
		}
		switch value.String() {
		case "ctrl+c", "q":
			return m, tea.Quit
		case "up", "k":
			if m.running {
				m.message = "Command is still running; server selection is locked."
			} else if m.selected > 0 {
				m.selected--
				m.loadSelectedHost()
			}
		case "down", "j":
			if m.running {
				m.message = "Command is still running; server selection is locked."
			} else if m.selected < len(m.hosts)-1 {
				m.selected++
				m.loadSelectedHost()
			}
		case "tab", "e":
			m.focusInput = true
			return m, m.command.Focus()
		case "enter":
			return m.executeWithApproval("")
		case "h":
			return m.checkHost()
		case "n":
			m.addHostMode = true
			m.hostField = 0
			m.message = "Add a key-based server. Fields marked * are required."
			return m, m.hostInputs[0].Focus()
		case "m":
			if !m.hasHosts() {
				m.message = "Register or bootstrap a host first."
				return m, nil
			}
			m.editHostMode = true
			m.hostField = 0
			m.hostInputs = newHostInputs()
			values := []string{m.hosts[m.selected].Alias, m.selectedHost.Address, m.selectedHost.User, strconv.Itoa(m.selectedHost.Port), m.selectedHost.Environment, m.selectedHost.HostKeySHA256, m.selectedHost.PrivateKey}
			for index, item := range values {
				m.hostInputs[index].SetValue(item)
			}
			m.message = "Edit selected server metadata. Credentials and policies are preserved."
			return m, m.hostInputs[0].Focus()
		case "b":
			m.bootstrapMode = true
			m.bootstrapField = 0
			m.message = "Bootstrap from address, user, and password."
			return m, m.bootstrapInputs[0].Focus()
		case "p":
			if !m.hasHosts() {
				m.message = "Register or bootstrap a host first."
				return m, nil
			}
			m.policyMode = true
			m.policyInput.SetValue("")
			m.message = "Enter an exact read command. Enter adds; Ctrl+D removes it."
			return m, m.policyInput.Focus()
		case "l":
			entries, err := audit.Recent(m.options.AuditPath, 8)
			if err != nil {
				m.message = "Could not open audit activity: " + err.Error()
				return m, nil
			}
			m.auditEntries = entries
			m.auditMode = true
			m.message = "Showing verified local audit entries."
			return m, nil
		case "x":
			if !m.hasHosts() || len(m.hosts) == 1 {
				m.message = "The last registered host cannot be removed from the TUI."
				return m, nil
			}
			m.removeMode = true
			m.removeInput.SetValue("")
			m.message = "This forgets only the local registration; remote keys remain unchanged."
			return m, m.removeInput.Focus()
		case "a":
			return m.requestApproval()
		case "A":
			if m.pending == nil {
				m.message = "Create an approval request first with a."
				return m, nil
			}
			m.approvalMode = true
			m.approvalInput.SetValue("")
			return m, m.approvalInput.Focus()
		}
	case executionDone:
		m.running = false
		m.response = &value.response
		if value.response.OK {
			m.message = "Command completed."
			m.pending = nil
		} else if value.response.Error != nil {
			m.message = value.response.Error.Message
			if value.response.Error.Code == "approval_required" {
				m.message = "Write is reviewed but needs approval. Press a to create a request."
			}
		} else {
			m.message = "Command exited with a non-zero status."
		}
	case hostCheckDone:
		m.running = false
		m.response = &value.response
		if value.response.OK {
			m.message = "Pinned host key verified."
		} else if value.response.Error != nil {
			m.message = value.response.Error.Message
		}
	case bootstrapDone:
		m.running = false
		if value.err != nil {
			m.message = "Bootstrap failed: " + value.err.Error()
			return m, nil
		}
		if err := config.RegisterBootstrapHost(m.options.ConfigPath, value.alias, value.result.Address, value.result.User, value.result.HostKeySHA256, value.result.PrivateKey, value.result.Port); err != nil {
			m.message = "Key installed but host registration failed: " + err.Error()
			return m, nil
		}
		hosts, err := config.Summaries(m.options.ConfigPath)
		if err != nil {
			m.message = "Bootstrap completed but inventory refresh failed: " + err.Error()
			return m, nil
		}
		m.hosts = hosts
		for index, host := range hosts {
			if host.Alias == value.alias {
				m.selected = index
			}
		}
		m.loadSelectedHost()
		m.bootstrapInputs = newBootstrapInputs()
		m.bootstrapValues = nil
		m.bootstrapKey = ""
		m.message = "Key created, installed, and registered with the initial read allowlist."
	case bootstrapFingerprintDone:
		m.running = false
		if value.err != nil {
			m.bootstrapMode = true
			m.message = "Could not read the presented host key: " + value.err.Error()
			return m, m.bootstrapInputs[m.bootstrapField].Focus()
		}
		m.bootstrapKey = value.fingerprint.SHA256
		m.trustMode = true
		m.trustInput.SetValue("")
		m.message = "Compare the displayed SHA256 key with an independent server record before trusting it."
		return m, m.trustInput.Focus()
	}
	return m, nil
}

func (m model) updateApprovalInput(value tea.KeyMsg) (tea.Model, tea.Cmd) {
	switch value.String() {
	case "esc":
		m.approvalMode = false
		m.approvalInput.Blur()
		return m, nil
	case "enter":
		return m.confirmApproval()
	case "ctrl+c", "q":
		return m, tea.Quit
	}
	var command tea.Cmd
	m.approvalInput, command = m.approvalInput.Update(value)
	return m, command
}

func (m model) executeWithApproval(approvalID string) (tea.Model, tea.Cmd) {
	if m.running {
		return m, nil
	}
	if !m.hasHosts() {
		m.message = "Register or bootstrap a host first."
		return m, nil
	}
	command := strings.TrimSpace(m.command.Value())
	if command == "" {
		m.message = "A command is required."
		return m, nil
	}
	m.running = true
	m.message = "Running through shared policy…"
	host := m.hosts[m.selected].Alias
	return m, func() tea.Msg {
		return executionDone{response: app.Execute(app.Options{HostAlias: host, Command: command, ConfigPath: m.options.ConfigPath, AuditPath: m.options.AuditPath, Timeout: m.options.Timeout, ApprovalID: approvalID, MaxOutputBytes: m.options.MaxOutputBytes})}
	}
}

func (m model) checkHost() (tea.Model, tea.Cmd) {
	if m.running {
		return m, nil
	}
	if !m.hasHosts() {
		m.message = "Register or bootstrap a host first."
		return m, nil
	}
	m.running = true
	m.message = "Checking pinned host key…"
	host := m.hosts[m.selected].Alias
	return m, func() tea.Msg {
		return hostCheckDone{response: app.CheckHost(app.HostCheckOptions{HostAlias: host, ConfigPath: m.options.ConfigPath, AuditPath: m.options.AuditPath, Timeout: m.options.Timeout})}
	}
}

func (m model) requestApproval() (tea.Model, tea.Cmd) {
	if !m.hasHosts() {
		m.message = "Register or bootstrap a host first."
		return m, nil
	}
	command := strings.TrimSpace(m.command.Value())
	host := m.hosts[m.selected].Alias
	hostConfig, err := config.Load(m.options.ConfigPath, host)
	if err != nil || classify.Command(command) != classify.Write || !hostConfig.AllowsWriteCommand(command) {
		m.message = "Only exact reviewed write commands can request approval."
		return m, nil
	}
	request, err := approval.Create(approval.Directory(m.options.AuditPath), host, command, string(classify.Write), 10*time.Minute)
	if err != nil {
		m.message = "Could not create approval request: " + err.Error()
		return m, nil
	}
	if err := audit.Append(m.options.AuditPath, audit.Entry{ExecutionID: request.ID, Event: "approval_requested", At: request.CreatedAt, Host: request.Host, Command: "command_hash=" + request.CommandHash, Risk: request.Risk, OK: true}); err != nil {
		if cleanupErr := approval.Delete(approval.Directory(m.options.AuditPath), request.ID); cleanupErr != nil {
			m.message = "Could not audit approval request; inactive request retained for local cleanup."
		} else {
			m.message = "Could not audit approval request; it was cancelled."
		}
		return m, nil
	}
	active, err := approval.Activate(approval.Directory(m.options.AuditPath), request.ID)
	if err != nil {
		if cleanupErr := approval.Delete(approval.Directory(m.options.AuditPath), request.ID); cleanupErr != nil {
			m.message = "Approval was audited but could not activate; inactive request retained for local cleanup."
		} else {
			m.message = "Approval was audited but could not activate; it was cancelled."
		}
		return m, nil
	}
	m.pending = &active
	m.message = "Approval request " + active.ID + " created. Press A to confirm it as a human."
	return m, nil
}

func newHostInputs() []textinput.Model {
	values := []struct{ label, placeholder string }{
		{"Alias *", "prod-web"},
		{"Address *", "ssh.example.internal"},
		{"User *", "operator"},
		{"Port *", "22"},
		{"Environment", "production"},
		{"Host key SHA256 *", "SHA256:verified-fingerprint"},
		{"Private key path *", "C:/Users/you/.ssh/id_ed25519"},
	}
	inputs := make([]textinput.Model, len(values))
	for index, value := range values {
		input := textinput.New()
		input.Prompt = value.label + ": "
		input.Placeholder = value.placeholder
		input.Width = 64
		input.CharLimit = 512
		inputs[index] = input
	}
	return inputs
}

func newBootstrapInputs() []textinput.Model {
	values := []struct{ label, placeholder string }{
		{"Alias *", "root-server"},
		{"Address *", "203.0.113.10"},
		{"User *", "root"},
		{"Password *", "hidden while typing"},
	}
	inputs := make([]textinput.Model, len(values))
	for index, value := range values {
		input := textinput.New()
		input.Prompt = value.label + ": "
		input.Placeholder = value.placeholder
		input.Width = 64
		input.CharLimit = 512
		if index == 3 {
			input.EchoMode = textinput.EchoPassword
			input.EchoCharacter = '•'
		}
		inputs[index] = input
	}
	return inputs
}

func (m model) updateBootstrap(value tea.KeyMsg) (tea.Model, tea.Cmd) {
	if m.trustMode {
		switch value.String() {
		case "esc":
			m.trustMode = false
			m.bootstrapMode = true
			m.trustInput.Blur()
			return m, m.bootstrapInputs[m.bootstrapField].Focus()
		case "enter":
			if strings.TrimSpace(m.trustInput.Value()) != "TRUST" {
				m.message = "Type TRUST exactly to accept the first presented host key."
				return m, nil
			}
			return m.startBootstrap()
		case "ctrl+c", "q":
			return m, tea.Quit
		}
		var command tea.Cmd
		m.trustInput, command = m.trustInput.Update(value)
		return m, command
	}
	switch value.String() {
	case "esc":
		m.bootstrapMode = false
		m.bootstrapInputs[m.bootstrapField].Blur()
		m.message = "Bootstrap cancelled."
		return m, nil
	case "tab", "down":
		m.bootstrapInputs[m.bootstrapField].Blur()
		m.bootstrapField = (m.bootstrapField + 1) % len(m.bootstrapInputs)
		return m, m.bootstrapInputs[m.bootstrapField].Focus()
	case "shift+tab", "up":
		m.bootstrapInputs[m.bootstrapField].Blur()
		m.bootstrapField = (m.bootstrapField - 1 + len(m.bootstrapInputs)) % len(m.bootstrapInputs)
		return m, m.bootstrapInputs[m.bootstrapField].Focus()
	case "enter":
		values := make([]string, len(m.bootstrapInputs))
		for index, input := range m.bootstrapInputs {
			values[index] = strings.TrimSpace(input.Value())
			if values[index] == "" {
				m.message = "All bootstrap fields are required."
				m.bootstrapField = index
				return m, m.bootstrapInputs[index].Focus()
			}
		}
		if err := config.HostAvailable(m.options.ConfigPath, values[0]); err != nil {
			m.message = "Cannot bootstrap this alias: " + err.Error()
			return m, nil
		}
		m.bootstrapValues = values
		m.bootstrapMode = false
		m.running = true
		m.message = "Reading the SSH host key before first-use trust…"
		return m, func() tea.Msg {
			fingerprint, err := sshclient.ScanHostKey(values[1], 22, 10*time.Second)
			return bootstrapFingerprintDone{fingerprint: fingerprint, err: err}
		}
	case "ctrl+c", "q":
		return m, tea.Quit
	}
	var command tea.Cmd
	m.bootstrapInputs[m.bootstrapField], command = m.bootstrapInputs[m.bootstrapField].Update(value)
	return m, command
}

func (m model) startBootstrap() (tea.Model, tea.Cmd) {
	values := append([]string(nil), m.bootstrapValues...)
	m.trustMode = false
	m.running = true
	m.message = "Generating and installing a dedicated SSH key…"
	m.bootstrapInputs[3].SetValue("")
	m.trustInput.SetValue("")
	home, _ := os.UserHomeDir()
	keyName := strings.Map(func(character rune) rune {
		if character >= 'a' && character <= 'z' || character >= 'A' && character <= 'Z' || character >= '0' && character <= '9' || character == '-' || character == '_' {
			return character
		}
		return '-'
	}, values[0])
	keyPath := filepath.Join(home, ".config", "lazyssh", "keys", "agent_"+keyName+"_ed25519")
	return m, func() tea.Msg {
		result, err := sshclient.BootstrapKey(context.Background(), sshclient.BootstrapOptions{Address: values[1], User: values[2], Password: values[3], PrivateKeyPath: keyPath, ExpectedHostKeySHA256: m.bootstrapKey, Timeout: 15 * time.Second})
		return bootstrapDone{alias: values[0], result: result, err: err}
	}
}

func (m *model) loadSelectedHost() {
	if !m.hasHosts() {
		m.selectedHost = config.Host{}
		return
	}
	host, err := config.Load(m.options.ConfigPath, m.hosts[m.selected].Alias)
	if err != nil {
		m.message = "Could not load selected host: " + err.Error()
		return
	}
	m.selectedHost = host
}

func (m model) updateAddHost(value tea.KeyMsg) (tea.Model, tea.Cmd) {
	switch value.String() {
	case "esc":
		m.addHostMode = false
		m.editHostMode = false
		m.hostInputs[m.hostField].Blur()
		m.message = "Host creation cancelled."
		return m, nil
	case "tab", "down":
		m.hostInputs[m.hostField].Blur()
		m.hostField = (m.hostField + 1) % len(m.hostInputs)
		return m, m.hostInputs[m.hostField].Focus()
	case "shift+tab", "up":
		m.hostInputs[m.hostField].Blur()
		m.hostField = (m.hostField - 1 + len(m.hostInputs)) % len(m.hostInputs)
		return m, m.hostInputs[m.hostField].Focus()
	case "enter":
		return m.saveHost()
	case "ctrl+c", "q":
		return m, tea.Quit
	}
	var command tea.Cmd
	m.hostInputs[m.hostField], command = m.hostInputs[m.hostField].Update(value)
	return m, command
}

func (m model) saveHost() (tea.Model, tea.Cmd) {
	values := make([]string, len(m.hostInputs))
	for index, input := range m.hostInputs {
		values[index] = strings.TrimSpace(input.Value())
		if values[index] == "" && index != 4 && !(m.editHostMode && index == 6) {
			m.message = "All host fields are required."
			m.hostField = index
			return m, m.hostInputs[index].Focus()
		}
	}
	port, err := strconv.Atoi(values[3])
	if err != nil || port < 1 || port > 65535 {
		m.message = "Port must be a number between 1 and 65535."
		m.hostField = 3
		return m, m.hostInputs[3].Focus()
	}
	host := config.Host{Address: values[1], User: values[2], Port: port, Environment: values[4], HostKeySHA256: values[5], PrivateKey: values[6], AllowedReadCommands: []string{"uptime", "df -h", "free -h", "hostname -f"}}
	if m.editHostMode {
		alias := m.hosts[m.selected].Alias
		if values[0] != alias {
			m.message = "Host alias cannot be changed here; register a new host instead."
			return m, nil
		}
		if m.selectedHost.PrivateKey == "" && values[6] != "" {
			m.message = "Credential method cannot be changed in the metadata editor."
			m.hostField = 6
			return m, m.hostInputs[6].Focus()
		}
		host = m.selectedHost
		host.Address, host.User, host.Port, host.Environment, host.HostKeySHA256 = values[1], values[2], port, values[4], values[5]
		if host.PrivateKey != "" {
			host.PrivateKey = values[6]
		}
		if err := config.UpdateHost(m.options.ConfigPath, alias, host); err != nil {
			m.message = "Could not update host: " + err.Error()
			return m, nil
		}
	} else if err := config.RegisterHost(m.options.ConfigPath, values[0], host); err != nil {
		m.message = "Could not register host: " + err.Error()
		return m, nil
	}
	hosts, err := config.Summaries(m.options.ConfigPath)
	if err != nil {
		m.message = "Host saved but could not refresh inventory: " + err.Error()
		return m, nil
	}
	m.hosts = hosts
	for index, summary := range hosts {
		if summary.Alias == values[0] {
			m.selected = index
			break
		}
	}
	m.loadSelectedHost()
	m.hostInputs = newHostInputs()
	m.hostField = 0
	m.addHostMode = false
	if m.editHostMode {
		m.message = "Selected server metadata updated; credentials and policies were preserved."
	} else {
		m.message = "Host registered with the initial read allowlist."
	}
	m.editHostMode = false
	return m, nil
}

func (m model) updateRemoveHost(value tea.KeyMsg) (tea.Model, tea.Cmd) {
	switch value.String() {
	case "esc":
		m.removeMode = false
		m.removeInput.Blur()
		m.message = "Host removal cancelled."
		return m, nil
	case "enter":
		alias := m.hosts[m.selected].Alias
		if strings.TrimSpace(m.removeInput.Value()) != alias {
			m.message = "Type the selected alias exactly to forget it."
			return m, nil
		}
		if err := config.RemoveHost(m.options.ConfigPath, alias); err != nil {
			m.message = "Could not remove host: " + err.Error()
			return m, nil
		}
		hosts, err := config.Summaries(m.options.ConfigPath)
		if err != nil {
			m.message = "Host removed but could not refresh inventory: " + err.Error()
			return m, nil
		}
		m.hosts = hosts
		if m.selected >= len(m.hosts) {
			m.selected = len(m.hosts) - 1
		}
		m.loadSelectedHost()
		m.removeMode = false
		m.removeInput.Blur()
		m.message = "Local host registration removed; remote authorized keys were not changed."
		return m, nil
	case "ctrl+c", "q":
		return m, tea.Quit
	}
	var command tea.Cmd
	m.removeInput, command = m.removeInput.Update(value)
	return m, command
}

func (m model) updatePolicy(value tea.KeyMsg) (tea.Model, tea.Cmd) {
	switch value.String() {
	case "esc":
		m.policyMode = false
		m.policyInput.Blur()
		m.message = "Policy editor closed."
		return m, nil
	case "enter":
		return m.changeReadPolicy(false)
	case "ctrl+d":
		return m.changeReadPolicy(true)
	case "ctrl+c", "q":
		return m, tea.Quit
	}
	var command tea.Cmd
	m.policyInput, command = m.policyInput.Update(value)
	return m, command
}

func (m model) changeReadPolicy(remove bool) (tea.Model, tea.Cmd) {
	command := strings.TrimSpace(m.policyInput.Value())
	if classify.Command(command) != classify.Read {
		m.message = "Only a conservative read command can be added to this policy."
		return m, nil
	}
	host := m.selectedHost
	index := -1
	for position, allowed := range host.AllowedReadCommands {
		if strings.TrimSpace(allowed) == command {
			index = position
			break
		}
	}
	if remove {
		if index < 0 {
			m.message = "That command is not in the selected read allowlist."
			return m, nil
		}
		host.AllowedReadCommands = append(host.AllowedReadCommands[:index], host.AllowedReadCommands[index+1:]...)
	} else {
		if index >= 0 {
			m.message = "That command is already allowed."
			return m, nil
		}
		host.AllowedReadCommands = append(host.AllowedReadCommands, command)
	}
	alias := m.hosts[m.selected].Alias
	if err := config.UpdateHost(m.options.ConfigPath, alias, host); err != nil {
		m.message = "Could not update read policy: " + err.Error()
		return m, nil
	}
	m.selectedHost = host
	hosts, err := config.Summaries(m.options.ConfigPath)
	if err == nil {
		m.hosts = hosts
	}
	m.policyInput.SetValue("")
	if remove {
		m.message = "Read command removed from the selected host policy."
	} else {
		m.message = "Read command added to the selected host policy."
	}
	return m, nil
}

func (m model) confirmApproval() (tea.Model, tea.Cmd) {
	if m.pending == nil || strings.TrimSpace(m.approvalInput.Value()) != m.pending.ID {
		m.message = "The confirmation must exactly match the approval request ID."
		return m, nil
	}
	key, err := config.ApprovalKey(m.options.ConfigPath)
	if err != nil {
		m.message = "Approval key unavailable: " + err.Error()
		return m, nil
	}
	approved, err := approval.Approve(approval.Directory(m.options.AuditPath), m.pending.ID, key)
	if err != nil {
		m.message = "Could not approve request: " + err.Error()
		return m, nil
	}
	if err := audit.Append(m.options.AuditPath, audit.Entry{ExecutionID: approved.ID, Event: "approval_approved", At: time.Now().UTC(), Host: approved.Host, Command: "command_hash=" + approved.CommandHash, Risk: approved.Risk, OK: true}); err != nil {
		_ = approval.Invalidate(approval.Directory(m.options.AuditPath), approved.ID)
		m.message = "Approval was recorded locally but could not be audited; execution is blocked."
		return m, nil
	}
	m.approvalMode = false
	m.approvalInput.Blur()
	m.message = "Approval confirmed; executing reviewed write…"
	return m.executeWithApproval(m.pending.ID)
}

func (m model) View() string {
	header := titleStyle.Render("lazyssh") + mutedStyle.Render("  secure SSH operator console")
	subtitle := mutedStyle.Render("Human dashboard · agent policy visible · no persistent shell")
	inventory := panelStyle.Width(31).Render(m.inventoryView())
	workspaceWidth := m.width - 36
	if workspaceWidth < 52 {
		workspaceWidth = 52
	}
	workspace := panelStyle.Width(workspaceWidth).Render(m.workspaceView())
	statusWidth := m.widthOr(88) - 4
	if statusWidth < 52 {
		statusWidth = 52
	}
	status := panelStyle.Width(statusWidth).Render(m.statusView())
	footer := mutedStyle.Render(fmt.Sprintf("host: %s  ·  Enter run  ·  h check  ·  p read policy  ·  l audit  ·  b bootstrap  ·  n add  ·  m edit host  ·  x forget  ·  ↑/↓ select  ·  e edit command  ·  a request approval  ·  A approve  ·  q quit", m.selectedAlias()))
	return header + "\n" + subtitle + "\n\n" + lipgloss.JoinHorizontal(lipgloss.Top, inventory, "  ", workspace) + "\n\n" + status + "\n" + footer + "\n"
}

func (m model) inventoryView() string {
	var builder strings.Builder
	builder.WriteString(labelStyle.Render("SERVER INVENTORY"))
	builder.WriteString("\n\n")
	if !m.hasHosts() {
		builder.WriteString(mutedStyle.Render("No registered servers.\n\nPress b to bootstrap using\naddress, user, and password.\n\nPress n to add an existing\nkey-based server."))
		return builder.String()
	}
	for index, host := range m.hosts {
		name := host.Alias
		if index == m.selected {
			name = activeStyle.Render("› " + name)
		} else {
			name = "  " + name
		}
		badge := mutedStyle.Render("human")
		if host.AgentReadReady {
			badge = successStyle.Render("agent-ready")
		}
		builder.WriteString(name + "\n")
		builder.WriteString("    " + mutedStyle.Render(host.Environment) + " · " + badge + "\n\n")
	}
	builder.WriteString(mutedStyle.Render("n adds a key-based host\nx forgets a local registration"))
	builder.WriteString("\n" + mutedStyle.Render("b bootstraps from password-only access"))
	builder.WriteString("\n" + mutedStyle.Render("p manages exact agent read commands"))
	builder.WriteString("\n" + mutedStyle.Render("l shows verified local audit activity"))
	builder.WriteString("\n" + mutedStyle.Render("m edits selected host metadata"))
	return builder.String()
}

func (m model) workspaceView() string {
	var builder strings.Builder
	builder.WriteString(labelStyle.Render("SELECTED SERVER"))
	builder.WriteString("\n")
	if !m.hasHosts() {
		builder.WriteString(mutedStyle.Render("No server selected.\n\nPress b to create a dedicated SSH key from password-only access, or n to register an existing key-based host."))
		return builder.String()
	}
	builder.WriteString(activeStyle.Render(fmt.Sprintf("%s@%s:%d", m.selectedHost.User, m.selectedHost.Address, m.selectedHost.Port)))
	builder.WriteString("\n")
	builder.WriteString(mutedStyle.Render(fmt.Sprintf("read allowlist: %d  ·  write allowlist: %d", len(m.selectedHost.AllowedReadCommands), len(m.selectedHost.AllowedWriteCommands))))
	builder.WriteString("\n\n")
	builder.WriteString(labelStyle.Render("COMMAND"))
	if m.focusInput {
		builder.WriteString(" " + successStyle.Render("EDITING"))
	} else {
		builder.WriteString(" " + mutedStyle.Render("press e or Tab to edit"))
	}
	builder.WriteString("\n")
	builder.WriteString(m.command.View())
	if m.auditMode {
		builder.WriteString("\n\n" + errorStyle.Render("VERIFIED LOCAL AUDIT ACTIVITY") + "\n")
		if len(m.auditEntries) == 0 {
			builder.WriteString(mutedStyle.Render("No local audit entries yet."))
		} else {
			for _, entry := range m.auditEntries {
				outcome := successStyle.Render("ok")
				if !entry.OK {
					outcome = errorStyle.Render("failed")
				}
				event := entry.Event
				if event == "" {
					event = "execution"
				}
				builder.WriteString(fmt.Sprintf("%s  %s  %s  %s  %s\n", mutedStyle.Render(entry.At.Local().Format("15:04:05")), outcome, entry.Host, event, entry.Risk))
			}
		}
		builder.WriteString("\n" + mutedStyle.Render("Esc or l: close"))
	} else if m.policyMode {
		builder.WriteString("\n\n" + errorStyle.Render("READ POLICY EDITOR") + "\n")
		builder.WriteString(mutedStyle.Render("Exact conservative reads only. Enter adds; Ctrl+D removes the typed command."))
		builder.WriteString("\n\n")
		if len(m.selectedHost.AllowedReadCommands) == 0 {
			builder.WriteString(mutedStyle.Render("No explicit reads: agents cannot execute on this host yet."))
		} else {
			for _, allowed := range m.selectedHost.AllowedReadCommands {
				builder.WriteString(successStyle.Render("✓ ") + allowed + "\n")
			}
		}
		builder.WriteString("\n" + m.policyInput.View())
	} else if m.bootstrapMode {
		builder.WriteString("\n\n" + errorStyle.Render("BOOTSTRAP FROM PASSWORD-ONLY ACCESS") + "\n")
		builder.WriteString(mutedStyle.Render("This generates an agent key, installs it remotely, and registers the host."))
		builder.WriteString("\n\n")
		for index, input := range m.bootstrapInputs {
			if index == m.bootstrapField {
				builder.WriteString(successStyle.Render(input.View()))
			} else {
				builder.WriteString(input.View())
			}
			builder.WriteString("\n")
		}
		builder.WriteString(mutedStyle.Render("Tab: next field · Enter: continue · Esc: cancel"))
	} else if m.trustMode {
		builder.WriteString("\n\n" + errorStyle.Render("FIRST-USE TRUST CONFIRMATION") + "\n")
		builder.WriteString(mutedStyle.Render("Only address, user, and password are available. Verify this SSH host key through an independent channel before continuing."))
		builder.WriteString("\n" + labelStyle.Render("SHA256: ") + activeStyle.Render(m.bootstrapKey))
		builder.WriteString("\n" + mutedStyle.Render("Type TRUST to pin it. Bootstrap rejects the connection if the key changes."))
		builder.WriteString("\n" + m.trustInput.View())
	} else if m.addHostMode || m.editHostMode {
		title := "ADD KEY-BASED SERVER"
		description := "Use a verified SHA256 host key. Choose a port and environment; initial safe reads are added."
		if m.editHostMode {
			title = "EDIT SELECTED SERVER"
			description = "Credentials and policies are preserved; only connection metadata can be updated."
		}
		builder.WriteString("\n\n" + errorStyle.Render(title) + "\n")
		builder.WriteString(mutedStyle.Render(description))
		builder.WriteString("\n\n")
		for index, input := range m.hostInputs {
			if index == m.hostField {
				builder.WriteString(successStyle.Render(input.View()))
			} else {
				builder.WriteString(input.View())
			}
			builder.WriteString("\n")
		}
		builder.WriteString(mutedStyle.Render("Tab: next field · Enter: save · Esc: cancel"))
	} else if m.removeMode {
		builder.WriteString("\n\n" + errorStyle.Render("FORGET LOCAL REGISTRATION") + "\n")
		builder.WriteString(mutedStyle.Render("Type the selected alias. The remote authorized key is unchanged."))
		builder.WriteString("\n" + m.removeInput.View())
	} else if m.approvalMode {
		builder.WriteString("\n\n" + errorStyle.Render("HUMAN APPROVAL CONFIRMATION") + "\n")
		builder.WriteString(mutedStyle.Render("Type the request ID exactly, then press Enter."))
		builder.WriteString("\n" + m.approvalInput.View())
	}
	return builder.String()
}

func (m model) statusView() string {
	if m.running {
		return labelStyle.Render("ACTIVITY") + "\n" + mutedStyle.Render(m.message)
	}
	if m.response == nil {
		return labelStyle.Render("ACTIVITY") + "\n" + mutedStyle.Render(m.message)
	}
	var builder strings.Builder
	builder.WriteString(labelStyle.Render("ACTIVITY"))
	builder.WriteString("\n")
	if m.response.OK {
		builder.WriteString(successStyle.Render(m.message))
	} else {
		builder.WriteString(errorStyle.Render(m.message))
	}
	if m.response.Stdout != "" {
		builder.WriteString("\n\n" + labelStyle.Render("STDOUT") + "\n" + m.response.Stdout)
	}
	if m.response.Stderr != "" {
		builder.WriteString("\n" + labelStyle.Render("STDERR") + "\n" + m.response.Stderr)
	}
	return builder.String()
}

func (m model) widthOr(fallback int) int {
	if m.width > 0 {
		return m.width
	}
	return fallback
}

func (m model) hasHosts() bool {
	return len(m.hosts) > 0
}

func (m model) selectedAlias() string {
	if !m.hasHosts() {
		return "none"
	}
	return m.hosts[m.selected].Alias
}
