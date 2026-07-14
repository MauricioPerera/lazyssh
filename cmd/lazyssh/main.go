package main

import (
	"bufio"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/example/lazyssh/internal/app"
	"github.com/example/lazyssh/internal/approval"
	"github.com/example/lazyssh/internal/audit"
	"github.com/example/lazyssh/internal/classify"
	"github.com/example/lazyssh/internal/config"
	"github.com/example/lazyssh/internal/mcpserver"
	"github.com/example/lazyssh/internal/result"
	"github.com/example/lazyssh/internal/sshclient"
	"github.com/example/lazyssh/internal/tui"
	"golang.org/x/term"
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: lazyssh <exec|agent|mcp|tui|audit|approval|host|doctor|config|bootstrap> [options]")
		os.Exit(2)
	}
	switch os.Args[1] {
	case "exec":
		execCommand(os.Args[2:], false)
	case "agent":
		agentCommand(os.Args[2:])
	case "mcp":
		mcpCommand(os.Args[2:])
	case "tui":
		tuiCommand(os.Args[2:])
	case "audit":
		auditCommand(os.Args[2:])
	case "approval":
		approvalCommand(os.Args[2:])
	case "host":
		hostCommand(os.Args[2:])
	case "doctor":
		doctorCommand(os.Args[2:])
	case "config":
		configCommand(os.Args[2:])
	case "bootstrap":
		bootstrapCommand(os.Args[2:])
	default:
		fmt.Fprintln(os.Stderr, "usage: lazyssh <exec|agent|mcp|tui|audit|approval|host|doctor|config|bootstrap> [options]")
		os.Exit(2)
	}
}

func bootstrapCommand(args []string) {
	if len(args) < 1 || args[0] != "key" {
		fmt.Fprintln(os.Stderr, "usage: lazyssh bootstrap key --address <host> --user <user> --trust-presented-key --json")
		os.Exit(2)
	}
	home, _ := os.UserHomeDir()
	defaultConfig, _ := paths()
	fs := flag.NewFlagSet("bootstrap key", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	address := fs.String("address", "", "SSH hostname or IP address")
	user := fs.String("user", "", "remote SSH user")
	port := fs.Int("port", 22, "SSH port")
	hostAlias := fs.String("host", "", "new registered host alias")
	configPath := fs.String("config", defaultConfig, "configuration YAML path")
	privateKey := fs.String("private-key", filepath.Join(home, ".config", "lazyssh", "keys", "agent_ed25519"), "new local private key path")
	timeout := fs.Duration("timeout", 15*time.Second, "connection timeout")
	trustPresentedKey := fs.Bool("trust-presented-key", false, "explicitly accept the key presented on first connection")
	jsonOutput := fs.Bool("json", false, "emit JSON")
	if err := fs.Parse(args[1:]); err != nil || !*jsonOutput || !*trustPresentedKey || *address == "" || *user == "" {
		fmt.Fprintln(os.Stderr, "bootstrap key requires --address, --user, --trust-presented-key, and --json")
		os.Exit(2)
	}
	if *hostAlias == "" {
		*hostAlias = bootstrapAlias(*user, *address)
	}
	if err := config.HostAvailable(*configPath, *hostAlias); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	if !term.IsTerminal(int(os.Stdin.Fd())) {
		fmt.Fprintln(os.Stderr, "bootstrap key requires a human TTY to enter the password")
		os.Exit(1)
	}
	fmt.Fprintf(os.Stderr, "Password for %s@%s: ", *user, *address)
	password, err := term.ReadPassword(int(os.Stdin.Fd()))
	fmt.Fprintln(os.Stderr)
	if err != nil || len(password) == 0 {
		fmt.Fprintln(os.Stderr, "password input failed")
		os.Exit(1)
	}
	passwordText := string(password)
	clear(password)
	result, err := sshclient.BootstrapKey(context.Background(), sshclient.BootstrapOptions{Address: *address, User: *user, Password: passwordText, Port: *port, Timeout: *timeout, PrivateKeyPath: *privateKey})
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	if err := config.RegisterBootstrapHost(*configPath, *hostAlias, result.Address, result.User, result.HostKeySHA256, result.PrivateKey, result.Port); err != nil {
		fmt.Fprintln(os.Stderr, "key installed but could not register host:", err)
		os.Exit(1)
	}
	writeJSON(struct {
		sshclient.BootstrapResult
		Host   string `json:"host"`
		Config string `json:"config"`
	}{BootstrapResult: result, Host: *hostAlias, Config: *configPath}, 0)
}

func bootstrapAlias(user, address string) string {
	value := strings.ToLower(strings.TrimSpace(user + "-" + address))
	return strings.Map(func(character rune) rune {
		if character >= 'a' && character <= 'z' || character >= '0' && character <= '9' || character == '-' {
			return character
		}
		return '-'
	}, value)
}

func configCommand(args []string) {
	if len(args) < 1 || args[0] != "init" {
		fmt.Fprintln(os.Stderr, "usage: lazyssh config init [--file <config.yaml>] --json")
		os.Exit(2)
	}
	defaultConfig, _ := paths()
	fs := flag.NewFlagSet("config init", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	path := fs.String("file", defaultConfig, "configuration YAML path")
	jsonOutput := fs.Bool("json", false, "emit JSON")
	if err := fs.Parse(args[1:]); err != nil || !*jsonOutput {
		fmt.Fprintln(os.Stderr, "config init requires --json")
		os.Exit(2)
	}
	if err := config.Init(*path); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	writeJSON(struct {
		OK   bool   `json:"ok"`
		File string `json:"file"`
	}{OK: true, File: *path}, 0)
}

func doctorCommand(args []string) {
	defaultConfig, _ := paths()
	fs := flag.NewFlagSet("doctor", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	configPath := fs.String("config", defaultConfig, "configuration YAML path")
	agent := fs.Bool("agent", false, "check readiness for MCP/agent use")
	jsonOutput := fs.Bool("json", false, "emit JSON report")
	if err := fs.Parse(args); err != nil || !*jsonOutput {
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
		} else {
			fmt.Fprintln(os.Stderr, "doctor requires --json")
		}
		os.Exit(2)
	}
	report := config.Doctor(*configPath, *agent)
	status := 1
	if report.OK {
		status = 0
	}
	writeJSON(report, status)
}

func hostCommand(args []string) {
	if len(args) < 1 {
		fmt.Fprintln(os.Stderr, "usage: lazyssh host <fingerprint|check> [options]")
		os.Exit(2)
	}
	switch args[0] {
	case "fingerprint":
		fs := flag.NewFlagSet("host fingerprint", flag.ContinueOnError)
		fs.SetOutput(os.Stderr)
		address := fs.String("address", "", "SSH hostname or IP address")
		port := fs.Int("port", 22, "SSH port")
		timeout := fs.Duration("timeout", 10*time.Second, "connection timeout")
		jsonOutput := fs.Bool("json", false, "emit JSON")
		if err := fs.Parse(args[1:]); err != nil || !*jsonOutput || *address == "" {
			fmt.Fprintln(os.Stderr, "host fingerprint requires --address and --json")
			os.Exit(2)
		}
		fingerprint, err := sshclient.ScanHostKey(*address, *port, *timeout)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		writeJSON(fingerprint, 0)
	case "check":
		defaultConfig, defaultAudit := paths()
		fs := flag.NewFlagSet("host check", flag.ContinueOnError)
		fs.SetOutput(os.Stderr)
		alias := fs.String("host", "", "registered SSH host alias")
		configPath := fs.String("config", defaultConfig, "configuration YAML path")
		auditPath := fs.String("audit-file", defaultAudit, "append-only audit JSONL path")
		timeout := fs.Duration("timeout", 10*time.Second, "connection timeout")
		jsonOutput := fs.Bool("json", false, "emit JSON")
		if err := fs.Parse(args[1:]); err != nil || !*jsonOutput || *alias == "" {
			fmt.Fprintln(os.Stderr, "host check requires --host and --json")
			os.Exit(2)
		}
		response := app.CheckHost(app.HostCheckOptions{HostAlias: *alias, ConfigPath: *configPath, AuditPath: *auditPath, Timeout: *timeout})
		if !response.OK {
			exit(response, 1)
		}
		writeJSON(struct {
			Host     string `json:"host"`
			Verified bool   `json:"verified"`
		}{Host: *alias, Verified: true}, 0)
	default:
		fmt.Fprintln(os.Stderr, "usage: lazyssh host <fingerprint|check> [options]")
		os.Exit(2)
	}
}

func paths() (string, string) {
	home, _ := os.UserHomeDir()
	return filepath.Join(home, ".config", "lazyssh", "config.yaml"), filepath.Join(home, ".local", "state", "lazyssh", "audit.jsonl")
}

func agentCommand(args []string) {
	if len(args) < 1 {
		fmt.Fprintln(os.Stderr, "usage: lazyssh agent <exec|hosts|doctor|check-host> [options]")
		os.Exit(2)
	}
	switch args[0] {
	case "exec":
		execCommand(args[1:], true)
	case "hosts":
		agentHostsCommand(args[1:])
	case "doctor":
		agentDoctorCommand(args[1:])
	case "check-host":
		agentCheckHostCommand(args[1:])
	default:
		fmt.Fprintln(os.Stderr, "usage: lazyssh agent <exec|hosts|doctor|check-host> [options]")
		os.Exit(2)
	}
}

func agentHostsCommand(args []string) {
	defaultConfig, _ := paths()
	fs := flag.NewFlagSet("agent hosts", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	configPath := fs.String("config", defaultConfig, "configuration YAML path")
	jsonOutput := fs.Bool("json", false, "emit JSON")
	if err := fs.Parse(args); err != nil || !*jsonOutput {
		fmt.Fprintln(os.Stderr, "agent hosts requires --json")
		os.Exit(2)
	}
	summaries, err := config.Summaries(*configPath)
	if err != nil {
		exit(writeError("invalid_config", err.Error()), 1)
	}
	writeJSON(summaries, 0)
}

func agentDoctorCommand(args []string) {
	defaultConfig, _ := paths()
	fs := flag.NewFlagSet("agent doctor", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	configPath := fs.String("config", defaultConfig, "configuration YAML path")
	jsonOutput := fs.Bool("json", false, "emit JSON")
	if err := fs.Parse(args); err != nil || !*jsonOutput {
		fmt.Fprintln(os.Stderr, "agent doctor requires --json")
		os.Exit(2)
	}
	report := config.Doctor(*configPath, true)
	status := 1
	if report.OK {
		status = 0
	}
	writeJSON(report, status)
}

func agentCheckHostCommand(args []string) {
	defaultConfig, defaultAudit := paths()
	fs := flag.NewFlagSet("agent check-host", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	host := fs.String("host", "", "registered SSH host alias")
	configPath := fs.String("config", defaultConfig, "configuration YAML path")
	auditPath := fs.String("audit-file", defaultAudit, "append-only audit JSONL path")
	timeout := fs.Duration("timeout", 10*time.Second, "connection timeout")
	jsonOutput := fs.Bool("json", false, "emit JSON")
	if err := fs.Parse(args); err != nil || !*jsonOutput || *host == "" {
		fmt.Fprintln(os.Stderr, "agent check-host requires --host and --json")
		os.Exit(2)
	}
	response := app.CheckHost(app.HostCheckOptions{HostAlias: *host, ConfigPath: *configPath, AuditPath: *auditPath, Timeout: *timeout})
	if response.OK {
		exit(response, 0)
	}
	exit(response, 1)
}

func execCommand(args []string, agent bool) {
	defaultConfig, defaultAudit := paths()
	fs := flag.NewFlagSet("exec", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	host := fs.String("host", "", "registered SSH host alias")
	command := fs.String("command", "", "remote command")
	configPath := fs.String("config", defaultConfig, "configuration YAML path")
	auditPath := fs.String("audit-file", defaultAudit, "append-only audit JSONL path")
	timeout := fs.Duration("timeout", 30*time.Second, "remote command timeout")
	maxOutput := fs.Int("max-output-bytes", sshclient.DefaultMaxOutputBytes, "combined stdout/stderr output limit")
	dryRun := fs.Bool("dry-run", false, "validate and classify without connecting")
	approvalID := fs.String("approval", "", "single-use human approval ID for reviewed writes")
	jsonOutput := fs.Bool("json", false, "emit one JSON result to stdout")
	if err := fs.Parse(args); err != nil {
		exit(writeError("invalid_arguments", err.Error()), 2)
	}
	if !*jsonOutput {
		exit(writeError("json_required", "exec requires --json so stdout remains machine-readable"), 2)
	}

	response := app.Execute(app.Options{
		HostAlias: *host, Command: *command, ConfigPath: *configPath,
		AuditPath: *auditPath, Timeout: *timeout, DryRun: *dryRun, ApprovalID: *approvalID, MaxOutputBytes: *maxOutput, Agent: agent,
	})
	if response.OK {
		exit(response, 0)
	}
	exit(response, 1)
}

func approvalCommand(args []string) {
	if len(args) < 1 {
		fmt.Fprintln(os.Stderr, "usage: lazyssh approval <request|approve> [options]")
		os.Exit(2)
	}
	defaultConfig, defaultAudit := paths()
	switch args[0] {
	case "request":
		fs := flag.NewFlagSet("approval request", flag.ContinueOnError)
		fs.SetOutput(os.Stderr)
		host := fs.String("host", "", "host alias")
		command := fs.String("command", "", "exact reviewed write command")
		configPath := fs.String("config", defaultConfig, "configuration path")
		auditPath := fs.String("audit-file", defaultAudit, "audit path")
		jsonOutput := fs.Bool("json", false, "emit JSON")
		if err := fs.Parse(args[1:]); err != nil || !*jsonOutput || *host == "" || *command == "" {
			fmt.Fprintln(os.Stderr, "approval request requires --host, --command, and --json")
			os.Exit(2)
		}
		hostConfig, err := config.Load(*configPath, *host)
		if err != nil || classify.Command(*command) != classify.Write || !hostConfig.AllowsWriteCommand(*command) {
			fmt.Fprintln(os.Stderr, "approval requests are limited to reviewed write commands")
			os.Exit(1)
		}
		request, err := approval.Create(approval.Directory(*auditPath), *host, *command, string(classify.Write), 10*time.Minute)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		if err := recordApprovalAudit(*auditPath, request, "approval_requested"); err != nil {
			if cleanupErr := approval.Delete(approval.Directory(*auditPath), request.ID); cleanupErr != nil {
				fmt.Fprintln(os.Stderr, "inactive approval retained for local cleanup:", cleanupErr)
			}
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		active, err := approval.Activate(approval.Directory(*auditPath), request.ID)
		if err != nil {
			if cleanupErr := approval.Delete(approval.Directory(*auditPath), request.ID); cleanupErr != nil {
				fmt.Fprintln(os.Stderr, "inactive approval retained for local cleanup:", cleanupErr)
			}
			fmt.Fprintln(os.Stderr, "approval request was audited but could not be activated:", err)
			os.Exit(1)
		}
		writeJSON(active, 0)
	case "approve":
		fs := flag.NewFlagSet("approval approve", flag.ContinueOnError)
		fs.SetOutput(os.Stderr)
		id := fs.String("id", "", "approval ID")
		configPath := fs.String("config", defaultConfig, "configuration path")
		auditPath := fs.String("audit-file", defaultAudit, "audit path")
		jsonOutput := fs.Bool("json", false, "emit JSON")
		if err := fs.Parse(args[1:]); err != nil || !*jsonOutput || *id == "" {
			fmt.Fprintln(os.Stderr, "approval approve requires --id and --json")
			os.Exit(2)
		}
		if !term.IsTerminal(int(os.Stdin.Fd())) {
			fmt.Fprintln(os.Stderr, "approval approve requires a human TTY")
			os.Exit(1)
		}
		fmt.Fprintf(os.Stderr, "Type %s to approve this exact plan: ", *id)
		confirmation, err := bufio.NewReader(os.Stdin).ReadString('\n')
		if err != nil || strings.TrimSpace(confirmation) != *id {
			fmt.Fprintln(os.Stderr, "approval confirmation did not match")
			os.Exit(1)
		}
		key, err := config.ApprovalKey(*configPath)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		request, err := approval.Approve(approval.Directory(*auditPath), *id, key)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		if err := recordApprovalAudit(*auditPath, request, "approval_approved"); err != nil {
			_ = approval.Invalidate(approval.Directory(*auditPath), request.ID)
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		writeJSON(request, 0)
	default:
		fmt.Fprintln(os.Stderr, "usage: lazyssh approval <request|approve> [options]")
		os.Exit(2)
	}
}

func mcpCommand(args []string) {
	defaultConfig, defaultAudit := paths()
	fs := flag.NewFlagSet("mcp", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	configPath := fs.String("config", defaultConfig, "configuration YAML path")
	auditPath := fs.String("audit-file", defaultAudit, "append-only audit JSONL path")
	timeout := fs.Duration("timeout", 30*time.Second, "remote command timeout")
	maxOutput := fs.Int("max-output-bytes", sshclient.DefaultMaxOutputBytes, "combined stdout/stderr output limit")
	if err := fs.Parse(args); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	mcpserver.Serve(bufio.NewScanner(os.Stdin), os.Stdout, mcpserver.Options{ConfigPath: *configPath, AuditPath: *auditPath, Timeout: *timeout, MaxOutputBytes: *maxOutput})
}

func tuiCommand(args []string) {
	defaultConfig, defaultAudit := paths()
	fs := flag.NewFlagSet("tui", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	configPath := fs.String("config", defaultConfig, "configuration YAML path")
	auditPath := fs.String("audit-file", defaultAudit, "append-only audit JSONL path")
	timeout := fs.Duration("timeout", 30*time.Second, "remote command timeout")
	maxOutput := fs.Int("max-output-bytes", sshclient.DefaultMaxOutputBytes, "combined stdout/stderr output limit")
	if err := fs.Parse(args); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	if err := tui.Run(tui.Options{ConfigPath: *configPath, AuditPath: *auditPath, Timeout: *timeout, MaxOutputBytes: *maxOutput}); err != nil {
		fmt.Fprintln(os.Stderr, "tui:", err)
		os.Exit(1)
	}
}

func auditCommand(args []string) {
	if len(args) < 1 || args[0] != "verify" {
		fmt.Fprintln(os.Stderr, "usage: lazyssh audit verify --file <audit.jsonl> --json")
		os.Exit(2)
	}
	_, defaultAudit := paths()
	fs := flag.NewFlagSet("audit verify", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	path := fs.String("file", defaultAudit, "audit JSONL path")
	jsonOutput := fs.Bool("json", false, "emit JSON report")
	if err := fs.Parse(args[1:]); err != nil || !*jsonOutput {
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
		} else {
			fmt.Fprintln(os.Stderr, "audit verify requires --json")
		}
		os.Exit(2)
	}
	report := audit.Verify(*path)
	if err := json.NewEncoder(os.Stdout).Encode(report); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	if !report.OK {
		os.Exit(1)
	}
}

func writeError(code, message string) result.Response {
	return result.Failure("", "", "", false, code, message)
}

func exit(response result.Response, status int) {
	if err := json.NewEncoder(os.Stdout).Encode(response); err != nil {
		fmt.Fprintln(os.Stderr, "could not encode JSON response:", err)
		status = 1
	}
	os.Exit(status)
}

func writeJSON(value any, status int) {
	if err := json.NewEncoder(os.Stdout).Encode(value); err != nil {
		fmt.Fprintln(os.Stderr, err)
		status = 1
	}
	os.Exit(status)
}

func recordApprovalAudit(path string, request approval.Request, event string) error {
	return audit.Append(path, audit.Entry{ExecutionID: request.ID, Event: event, At: time.Now().UTC(), Host: request.Host, Command: "command_hash=" + request.CommandHash, Risk: request.Risk, OK: true})
}
