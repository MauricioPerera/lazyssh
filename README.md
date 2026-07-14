# lazyssh

`lazyssh` is the first safe, machine-readable increment of a dual-interface SSH tool: a future TUI for people, and JSON/MCP surfaces for agents. This version implements only non-interactive **read-risk** SSH commands.

Visit the multilingual overview for operators and technical users: [MauricioPerera.github.io/lazyssh](https://mauricioperera.github.io/lazyssh/).

## Status and safety boundary

- Hosts must be registered in YAML and pin an SSH SHA256 host-key fingerprint.
- Authentication supports a key path, an environment-backed key reference, or a local `ssh-agent`; an OpenSSH user certificate may be paired with a key.
- Human CLI/TUI authentication also supports an environment-backed password reference. Agents and MCP cannot use password authentication.
- No trust-on-first-use, plaintext passwords in configuration, PTY, persistent shells, `sudo`, writes, or destructive commands.
- Only conservative read commands are permitted (`df`, `ps`, `git status`, `systemctl status`, etc.). Unknown or composed shell commands are denied.
- Every attempt is appended to a local JSONL audit file with obvious `token=...`-style values redacted. Entries form a SHA-256 hash chain, so local alteration is detectable. Execution, host-key check, approval-request, and approval-confirmation events are audited; a successful execution is reported as failed if its audit entry cannot be written.
- An MCP stdio server exposes the same read-only operation to agents; it has no persistent shell or PTY.
- Hosts may define `allowed_read_commands`; when present, each command must exactly match a reviewed entry.
- MCP/agent execution always requires `allowed_read_commands`; it never inherits a broad human read policy implicitly.
- Reviewed write commands require a short-lived, single-use human approval signed by a separate `approval_key_ref` secret.

## Build

```powershell
go test ./...
go vet ./...
go build ./cmd/lazyssh
```

## Configuration

Create `~/.config/lazyssh/config.yaml`:

```powershell
# Creates a non-secret template and refuses to overwrite an existing file.
lazyssh config init --file C:/Users/you/.config/lazyssh/config.yaml --json
```

Or create it manually:

```yaml
hosts:
  staging-web:
    address: 203.0.113.10
    user: deploy
    port: 22
    host_key_sha256: "SHA256:replace-with-ssh-keygen-fingerprint"
    private_key: "C:/Users/you/.ssh/id_ed25519"
    # Or use a reference; never commit a key:
    # private_key_ref: "env:LAZYSSH_STAGING_KEY"
    # Human CLI/TUI only; never put the password itself in YAML:
    # password_ref: "env:LAZYSSH_STAGING_PASSWORD"
    # On a production host, restrict reads to reviewed exact commands:
    # allowed_read_commands:
    #   - "df -h"
    #   - "systemctl status nginx"
    # allowed_write_commands:
    #   - "systemctl reload nginx"
```

### Bootstrap from password-only access

When you only have an address, user, and password, a human can create a dedicated key for later agent use. This performs an explicit first-use trust decision, installs the generated public key in the remote user's `authorized_keys`, and stores the private key locally. It never prints or persists the password.

```powershell
lazyssh bootstrap key --address ssh.example.internal --user operator --trust-presented-key --json
```

The command automatically registers the returned host in the default configuration with a conservative read allowlist (`uptime`, `df -h`, `free -h`, `hostname -f`). Use `--host` and `--config` to choose its alias and configuration path. `--trust-presented-key` is intentionally required because this initial bootstrap cannot independently verify the server identity.

Get a host fingerprint through an independently verified channel, for example from the server administrator. Do not accept an unknown key on first connection.

To inspect what a server presents without trusting it, use:

```powershell
lazyssh host fingerprint --address ssh.example.internal --port 22 --json
```

This command deliberately does not update `config.yaml`. Compare the returned SHA256 fingerprint with an out-of-band value from the server administrator, then copy the verified value into `host_key_sha256`.

After configuring it, verify the pinned key without authentication or executing a remote command:

```powershell
lazyssh host check --host staging-web --config C:/Users/you/.config/lazyssh/config.yaml --json
```

For `ssh_agent: true`, set `SSH_AUTH_SOCK` and load the intended key into the local agent before launching `lazyssh`. The agent is used only for authentication; its private key is never read by lazyssh.

## Usage

```powershell
# Validate configuration and policy without connecting
lazyssh exec --host staging-web --command "df -h" --dry-run --json

# Execute a permitted read command
lazyssh exec --host staging-web --command "systemctl status nginx" --json

# Read-only CLI surface intended for an agent; it requires allowed_read_commands.
lazyssh agent exec --host staging-web --command "systemctl status nginx" --json

# Agent-safe discovery and local readiness checks.
lazyssh agent hosts --config C:/Users/you/.config/lazyssh/config.yaml --json
lazyssh agent doctor --config C:/Users/you/.config/lazyssh/config.yaml --json
lazyssh agent check-host --host staging-web --config C:/Users/you/.config/lazyssh/config.yaml --json
```

`stdout` always contains one JSON response for `exec`; diagnostics go to `stderr`. The default audit path is `~/.local/state/lazyssh/audit.jsonl` and can be changed with `--audit-file`. Remote `stdout` and `stderr` share a 1 MiB cap by default; use `--max-output-bytes` to adjust it. A response sets `output_truncated: true` when the cap is reached.

Verify the local audit chain at any time:

```powershell
lazyssh audit verify --file ~/.local/state/lazyssh/audit.jsonl --json
```

Check local setup without connecting to a host or reading key material:

```powershell
lazyssh doctor --config C:/Users/you/.config/lazyssh/config.yaml --agent --json
```

`--agent` additionally verifies that every configured host has an explicit read allowlist required by MCP. The report intentionally omits endpoints, fingerprints, key paths, and secrets.

## Reviewed writes and human approval

Writes remain disabled unless the host lists the exact command in `allowed_write_commands`. An agent or script may request approval, but cannot approve it. The human approval process must run in a real TTY and requires a separate key reference in the configuration:

```yaml
approval_key_ref: "env:LAZYSSH_APPROVAL_KEY"
```

Keep that environment variable out of the MCP server's process environment. Then use:

```powershell
# Creates a 10-minute request without executing anything.
lazyssh approval request --host staging-web --command "systemctl reload nginx" --json

# A human with the approval key runs this in an interactive TTY and types the request ID.
lazyssh approval approve --id apr-... --json

# The approved request can be used once, for that exact host and command.
lazyssh exec --host staging-web --command "systemctl reload nginx" --approval apr-... --json
```

Destructive and privileged commands remain unavailable. `lazyssh agent exec` and MCP remain read-only even after a human approves a write; the human CLI/TUI executes an approved write.

## MCP for agents

Start the server with stdout reserved for JSON-RPC:

```powershell
lazyssh mcp --config C:/path/to/config.yaml
```

It exposes `lazyssh_execute_read`, with `host`, `command`, and optional `dry_run` arguments, plus `lazyssh_list_hosts` for safe discovery of host aliases, environment labels, and `agent_read_ready` policy status. `lazyssh_doctor` checks safe local agent readiness, and `lazyssh_check_host` validates the configured SSH key pin without authentication or command execution. Agents can also call `lazyssh_request_write_approval` for an exact reviewed write; it creates an audited request only and cannot approve or execute it. All tools route through the same configuration validation, SSH host-key pinning, policy, timeout, and audit path as `lazyssh exec`.

Example client configuration:

```json
{
  "mcpServers": {
    "lazyssh": {
      "command": "lazyssh",
      "args": ["mcp", "--config", "C:/Users/you/.config/lazyssh/config.yaml"]
    }
  }
}
```

## TUI for operators

```powershell
lazyssh tui --config C:/Users/you/.config/lazyssh/config.yaml
```

Use `↑`/`↓` to select a registered host, `e` or `Tab` to edit the command, `Enter` to run it, `h` to verify its pinned host key without authenticating, `p` to manage exact agent read commands, `b` to bootstrap from address/user/password only, `n` to register a new key-based host, `x` to forget a local registration after typing its alias exactly, and `q` to quit. The TUI can open with no configuration: press `b` to begin from only address, user, and password. It reads and displays the presented SHA256 host key before accepting `TRUST`; compare it with an independent server record. Bootstrap then rejects the connection if that key changes, generates a dedicated key, installs it remotely, and registers the host. In the policy editor, `Enter` adds a conservative read command and `Ctrl+D` removes the exact typed command. Forgetting a host never removes its remote authorized key. The inventory shows each environment, agent-readiness status, and the selected host's connection/allowlist summary. The TUI uses the exact same policy, host-key pinning, timeout, and audit path as the CLI and MCP server; it does not provide an unrestricted remote shell.

For an exact reviewed write, first press `Enter` to receive the policy result, then `a` to create an approval request and `A` to type its exact ID as the human confirmation. The TUI only completes this flow when its process has the separate approval key; an MCP process should not receive that key.
