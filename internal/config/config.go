package config

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

const Template = `# Fill every placeholder from an independently verified source.
approval_key_ref: "env:LAZYSSH_APPROVAL_KEY"

hosts:
  example-host:
    address: "ssh.example.internal"
    user: "operator"
    port: 22
    environment: "staging"
    host_key_sha256: "SHA256:replace-with-verified-fingerprint"
    # Configure exactly one credential source:
    private_key: "C:/Users/you/.ssh/id_ed25519"
    # private_key_ref: "env:LAZYSSH_PRIVATE_KEY"
    # password_ref: "env:LAZYSSH_PASSWORD"
    # ssh_agent: true
    allowed_read_commands:
      - "df -h"
    allowed_write_commands:
      - "systemctl reload nginx"
`

type File struct {
	ApprovalKeyRef string          `yaml:"approval_key_ref"`
	Hosts          map[string]Host `yaml:"hosts"`
}
type Host struct {
	Address              string   `yaml:"address"`
	User                 string   `yaml:"user"`
	Port                 int      `yaml:"port"`
	Environment          string   `yaml:"environment"`
	HostKeySHA256        string   `yaml:"host_key_sha256"`
	PrivateKey           string   `yaml:"private_key"`
	PrivateKeyRef        string   `yaml:"private_key_ref"`
	PasswordRef          string   `yaml:"password_ref"`
	SSHAgent             bool     `yaml:"ssh_agent"`
	Certificate          string   `yaml:"certificate"`
	AllowedReadCommands  []string `yaml:"allowed_read_commands"`
	AllowedWriteCommands []string `yaml:"allowed_write_commands"`
}

type Summary struct {
	Alias          string `json:"alias"`
	Environment    string `json:"environment,omitempty"`
	AgentReadReady bool   `json:"agent_read_ready"`
}

// DoctorReport contains only operational readiness metadata; it never includes
// endpoint addresses, key paths, credential values, or host-key fingerprints.
type DoctorReport struct {
	OK     bool         `json:"ok"`
	Agent  bool         `json:"agent"`
	Hosts  []DoctorHost `json:"hosts,omitempty"`
	Errors []string     `json:"errors,omitempty"`
}

type DoctorHost struct {
	Alias                string `json:"alias"`
	Environment          string `json:"environment,omitempty"`
	Valid                bool   `json:"valid"`
	CredentialAvailable  bool   `json:"credential_available"`
	AgentReadPolicyReady bool   `json:"agent_read_policy_ready"`
	CertificateAvailable bool   `json:"certificate_available"`
	Issue                string `json:"issue,omitempty"`
}

var DefaultAgentReadCommands = []string{"uptime", "df -h", "free -h", "hostname -f"}

// Init writes a non-secret starter configuration and refuses to overwrite an
// existing file.
func Init(path string) error {
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return fmt.Errorf("create config directory: %w", err)
	}
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if os.IsExist(err) {
		return fmt.Errorf("refusing to overwrite existing config")
	}
	if err != nil {
		return fmt.Errorf("create config template: %w", err)
	}
	if _, err := file.WriteString(Template); err != nil {
		_ = file.Close()
		_ = os.Remove(path)
		return fmt.Errorf("write config template: %w", err)
	}
	if err := file.Close(); err != nil {
		return fmt.Errorf("close config template: %w", err)
	}
	return nil
}

// HostAvailable reports whether an alias can be safely registered without
// replacing a host that already exists in the configuration.
func HostAvailable(path, alias string) error {
	file, err := loadFile(path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	if _, exists := file.Hosts[alias]; exists {
		return fmt.Errorf("host alias %q already exists", alias)
	}
	return nil
}

// RegisterHost adds a fully validated host using an atomic local rewrite. It
// refuses to replace existing aliases.
func RegisterHost(path, alias string, host Host) error {
	if strings.TrimSpace(alias) == "" {
		return fmt.Errorf("host alias is required")
	}
	if err := host.Validate(); err != nil {
		return err
	}
	file, err := loadFile(path)
	if os.IsNotExist(err) {
		file = File{}
	} else if err != nil {
		return err
	}
	if file.Hosts == nil {
		file.Hosts = map[string]Host{}
	}
	if _, exists := file.Hosts[alias]; exists {
		return fmt.Errorf("host alias %q already exists", alias)
	}
	file.Hosts[alias] = host
	return saveFile(path, file)
}

// RegisterBootstrapHost records a newly bootstrapped key-based host with a
// conservative initial agent read allowlist.
func RegisterBootstrapHost(path, alias, address, user, fingerprint, privateKey string, port int) error {
	return RegisterHost(path, alias, Host{
		Address:             address,
		User:                user,
		Port:                port,
		HostKeySHA256:       fingerprint,
		PrivateKey:          privateKey,
		AllowedReadCommands: append([]string(nil), DefaultAgentReadCommands...),
	})
}

// RemoveHost forgets a local host registration. It never contacts the server
// and does not revoke any key that may remain in authorized_keys remotely.
func RemoveHost(path, alias string) error {
	file, err := loadFile(path)
	if err != nil {
		return err
	}
	if _, exists := file.Hosts[alias]; !exists {
		return fmt.Errorf("host alias %q does not exist", alias)
	}
	delete(file.Hosts, alias)
	return saveFile(path, file)
}

// UpdateHost replaces one existing host after validating its complete policy.
func UpdateHost(path, alias string, host Host) error {
	if err := host.Validate(); err != nil {
		return err
	}
	file, err := loadFile(path)
	if err != nil {
		return err
	}
	if _, exists := file.Hosts[alias]; !exists {
		return fmt.Errorf("host alias %q does not exist", alias)
	}
	file.Hosts[alias] = host
	return saveFile(path, file)
}

func saveFile(path string, file File) error {
	data, err := yaml.Marshal(file)
	if err != nil {
		return fmt.Errorf("encode config: %w", err)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return fmt.Errorf("create config directory: %w", err)
	}
	temporary, err := os.CreateTemp(filepath.Dir(path), ".lazyssh-config-*")
	if err != nil {
		return fmt.Errorf("create temporary config: %w", err)
	}
	temporaryName := temporary.Name()
	defer os.Remove(temporaryName)
	if err := temporary.Chmod(0600); err != nil {
		_ = temporary.Close()
		return fmt.Errorf("protect temporary config: %w", err)
	}
	if _, err := temporary.Write(data); err != nil {
		_ = temporary.Close()
		return fmt.Errorf("write config: %w", err)
	}
	if err := temporary.Close(); err != nil {
		return fmt.Errorf("close config: %w", err)
	}
	if err := os.Rename(temporaryName, path); err != nil {
		return fmt.Errorf("replace config: %w", err)
	}
	return nil
}

func loadFile(path string) (File, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return File{}, err
	}
	var file File
	if err := yaml.Unmarshal(data, &file); err != nil {
		return File{}, fmt.Errorf("parse config: %w", err)
	}
	return file, nil
}

func Load(path, alias string) (Host, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return Host{}, fmt.Errorf("read config: %w", err)
	}
	var file File
	if err := yaml.Unmarshal(data, &file); err != nil {
		return Host{}, fmt.Errorf("parse config: %w", err)
	}
	host, ok := file.Hosts[alias]
	if !ok {
		return Host{}, fmt.Errorf("host alias %q is not registered", alias)
	}
	if err := host.Validate(); err != nil {
		return Host{}, err
	}
	return host, nil
}

func Aliases(path string) ([]string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read config: %w", err)
	}
	var file File
	if err := yaml.Unmarshal(data, &file); err != nil {
		return nil, fmt.Errorf("parse config: %w", err)
	}
	aliases := make([]string, 0, len(file.Hosts))
	for alias, host := range file.Hosts {
		if err := host.Validate(); err != nil {
			return nil, fmt.Errorf("host %q: %w", alias, err)
		}
		aliases = append(aliases, alias)
	}
	if len(aliases) == 0 {
		return nil, fmt.Errorf("configuration contains no hosts")
	}
	sort.Strings(aliases)
	return aliases, nil
}

// Summaries exposes only non-sensitive host metadata suitable for UI and agent discovery.
func Summaries(path string) ([]Summary, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read config: %w", err)
	}
	var file File
	if err := yaml.Unmarshal(data, &file); err != nil {
		return nil, fmt.Errorf("parse config: %w", err)
	}
	summaries := make([]Summary, 0, len(file.Hosts))
	for alias, host := range file.Hosts {
		if err := host.Validate(); err != nil {
			return nil, fmt.Errorf("host %q: %w", alias, err)
		}
		summaries = append(summaries, Summary{Alias: alias, Environment: host.Environment, AgentReadReady: len(host.AllowedReadCommands) > 0})
	}
	sort.Slice(summaries, func(i, j int) bool { return summaries[i].Alias < summaries[j].Alias })
	return summaries, nil
}

// Doctor validates local readiness only. It does not contact SSH servers or
// read private-key contents, making it suitable for diagnostics and CI.
func Doctor(path string, agent bool) DoctorReport {
	report := DoctorReport{Agent: agent}
	data, err := os.ReadFile(path)
	if err != nil {
		report.Errors = []string{"read config: " + err.Error()}
		return report
	}
	var file File
	if err := yaml.Unmarshal(data, &file); err != nil {
		report.Errors = []string{"parse config: " + err.Error()}
		return report
	}
	if len(file.Hosts) == 0 {
		report.Errors = []string{"configuration contains no hosts"}
		return report
	}
	aliases := make([]string, 0, len(file.Hosts))
	for alias := range file.Hosts {
		aliases = append(aliases, alias)
	}
	sort.Strings(aliases)
	report.OK = true
	for _, alias := range aliases {
		host := file.Hosts[alias]
		entry := DoctorHost{Alias: alias, Environment: host.Environment, AgentReadPolicyReady: len(host.AllowedReadCommands) > 0}
		if err := host.Validate(); err != nil {
			entry.Issue = err.Error()
			report.OK = false
			report.Hosts = append(report.Hosts, entry)
			continue
		}
		entry.Valid = true
		entry.CredentialAvailable = credentialAvailable(host)
		entry.CertificateAvailable = host.Certificate == "" || fileExists(host.Certificate)
		if !entry.CredentialAvailable {
			entry.Issue = "configured credential is not available locally"
		}
		if entry.Issue == "" && !entry.CertificateAvailable {
			entry.Issue = "configured certificate is not available locally"
		}
		if entry.Issue == "" && agent && !entry.AgentReadPolicyReady {
			entry.Issue = "agent use requires allowed_read_commands"
		}
		if entry.Issue != "" {
			report.OK = false
		}
		report.Hosts = append(report.Hosts, entry)
	}
	return report
}

func credentialAvailable(host Host) bool {
	if host.SSHAgent {
		return os.Getenv("SSH_AUTH_SOCK") != ""
	}
	if host.PrivateKey != "" {
		return fileExists(host.PrivateKey)
	}
	if strings.HasPrefix(host.PasswordRef, "env:") {
		return os.Getenv(strings.TrimPrefix(host.PasswordRef, "env:")) != ""
	}
	if strings.HasPrefix(host.PrivateKeyRef, "env:") {
		return os.Getenv(strings.TrimPrefix(host.PrivateKeyRef, "env:")) != ""
	}
	return false
}

func fileExists(path string) bool {
	info, err := os.Stat(path)
	return err == nil && !info.IsDir()
}

func (h Host) Validate() error {
	if strings.TrimSpace(h.Address) == "" || strings.TrimSpace(h.User) == "" {
		return fmt.Errorf("host requires address and user")
	}
	if h.Port < 0 || h.Port > 65535 {
		return fmt.Errorf("port must be between 1 and 65535")
	}
	if strings.TrimSpace(h.HostKeySHA256) == "" || !strings.HasPrefix(h.HostKeySHA256, "SHA256:") {
		return fmt.Errorf("host_key_sha256 must be an SSH SHA256 fingerprint")
	}
	credentialSources := 0
	if h.PrivateKey != "" {
		credentialSources++
	}
	if h.PrivateKeyRef != "" {
		credentialSources++
	}
	if h.PasswordRef != "" {
		credentialSources++
	}
	if h.SSHAgent {
		credentialSources++
	}
	if credentialSources != 1 {
		return fmt.Errorf("configure exactly one of private_key, private_key_ref, password_ref, or ssh_agent")
	}
	if h.PrivateKeyRef != "" && !strings.HasPrefix(h.PrivateKeyRef, "env:") {
		return fmt.Errorf("private_key_ref must use env:NAME")
	}
	if h.PasswordRef != "" && !strings.HasPrefix(h.PasswordRef, "env:") {
		return fmt.Errorf("password_ref must use env:NAME")
	}
	if h.Certificate != "" && (h.SSHAgent || h.PasswordRef != "") {
		return fmt.Errorf("certificate currently requires private_key or private_key_ref")
	}
	return nil
}

func (h Host) Endpoint() string {
	port := h.Port
	if port == 0 {
		port = 22
	}
	return net.JoinHostPort(h.Address, fmt.Sprintf("%d", port))
}

func (h Host) PrivateKeyBytes() ([]byte, error) {
	if h.SSHAgent {
		return nil, fmt.Errorf("ssh_agent hosts do not expose a private key")
	}
	if h.PrivateKey != "" {
		data, err := os.ReadFile(h.PrivateKey)
		if err != nil {
			return nil, fmt.Errorf("read private key: %w", err)
		}
		return data, nil
	}
	const prefix = "env:"
	if !strings.HasPrefix(h.PrivateKeyRef, prefix) {
		return nil, fmt.Errorf("private_key_ref currently supports only env:NAME")
	}
	value := os.Getenv(strings.TrimPrefix(h.PrivateKeyRef, prefix))
	if value == "" {
		return nil, fmt.Errorf("private key environment reference is unset")
	}
	return []byte(value), nil
}

func (h Host) Password() (string, error) {
	if !strings.HasPrefix(h.PasswordRef, "env:") {
		return "", fmt.Errorf("password_ref currently supports only env:NAME")
	}
	value := os.Getenv(strings.TrimPrefix(h.PasswordRef, "env:"))
	if value == "" {
		return "", fmt.Errorf("password environment reference is unset")
	}
	return value, nil
}

// AllowsReadCommand optionally narrows the built-in read policy to exact, reviewed commands.
// An empty list keeps the baseline read classifier for backwards-compatible local use.
func (h Host) AllowsReadCommand(command string) bool {
	if len(h.AllowedReadCommands) == 0 {
		return true
	}
	command = strings.TrimSpace(command)
	for _, allowed := range h.AllowedReadCommands {
		if command == strings.TrimSpace(allowed) {
			return true
		}
	}
	return false
}

func (h Host) AllowsWriteCommand(command string) bool {
	command = strings.TrimSpace(command)
	for _, allowed := range h.AllowedWriteCommands {
		if command == strings.TrimSpace(allowed) {
			return true
		}
	}
	return false
}

func ApprovalKey(path string) ([]byte, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read config: %w", err)
	}
	var file File
	if err := yaml.Unmarshal(data, &file); err != nil {
		return nil, fmt.Errorf("parse config: %w", err)
	}
	const prefix = "env:"
	if !strings.HasPrefix(file.ApprovalKeyRef, prefix) {
		return nil, fmt.Errorf("approval_key_ref must use env:NAME")
	}
	key := os.Getenv(strings.TrimPrefix(file.ApprovalKeyRef, prefix))
	if key == "" {
		return nil, fmt.Errorf("approval key environment reference is unset")
	}
	return []byte(key), nil
}
