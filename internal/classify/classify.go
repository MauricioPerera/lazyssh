package classify

import (
	"strings"
)

type Risk string

const (
	Read        Risk = "read"
	Write       Risk = "write"
	Destructive Risk = "destructive"
	Privileged  Risk = "privileged"
)

// Command returns a conservative risk. Unknown commands and shell composition are writes.
func Command(command string) Risk {
	trimmed := strings.TrimSpace(command)
	if trimmed == "" {
		return Write
	}
	lower := strings.ToLower(trimmed)
	if hasAny(lower, "sudo ", "sudo\t", " su ", "usermod", "useradd", "userdel", "visudo", "iptables", "nft ") {
		return Privileged
	}
	if hasAny(lower, "rm ", "rmdir ", "truncate ", "mkfs", " dd ", "drop ", "delete ", "shutdown", "reboot", "poweroff", "halt", "git reset --hard") {
		return Destructive
	}
	if strings.ContainsAny(trimmed, ";|&><`$\r\n") {
		return Write
	}
	fields := strings.Fields(lower)
	if len(fields) == 0 {
		return Write
	}
	if destructiveCommand(fields) {
		return Destructive
	}
	if readCommand(fields) {
		return Read
	}
	return Write
}

func destructiveCommand(fields []string) bool {
	command := fields[0]
	switch command {
	case "dd", "rm", "rmdir", "truncate", "shred", "wipefs", "shutdown", "reboot", "poweroff", "halt":
		return true
	}
	return strings.HasPrefix(command, "mkfs")
}

func readCommand(fields []string) bool {
	switch fields[0] {
	case "ls", "cat", "head", "tail", "grep", "ps", "df", "du", "free", "uptime", "uname", "whoami", "id", "pwd":
		return true
	case "hostname":
		return hostnameQuery(fields)
	case "date":
		return !hasField(fields, "-s", "--set") && !hasFieldPrefix(fields, "--set=", "-s=")
	case "rg":
		return !hasField(fields, "--pre") && !hasFieldPrefix(fields, "--pre=")
	case "find":
		return !hasField(fields, "-exec", "-execdir", "-ok", "-okdir", "-delete", "-fls") && !hasFieldPrefix(fields, "-fprint", "-fprintf")
	case "journalctl":
		return !hasFieldPrefix(fields, "--vacuum", "--rotate", "--flush")
	case "git":
		return len(fields) > 1 && (fields[1] == "status" || fields[1] == "log" || fields[1] == "diff" || fields[1] == "show" || fields[1] == "branch")
	case "systemctl":
		return len(fields) > 1 && (fields[1] == "status" || fields[1] == "is-active" || fields[1] == "list-units")
	case "docker":
		return len(fields) > 1 && (fields[1] == "ps" || fields[1] == "logs" || fields[1] == "inspect" || fields[1] == "images")
	}
	return false
}

func hostnameQuery(fields []string) bool {
	allowed := map[string]bool{"-d": true, "--domain": true, "-f": true, "--fqdn": true, "-i": true, "--ip-address": true, "-I": true, "--all-ip-addresses": true, "-s": true, "--short": true}
	for _, field := range fields[1:] {
		if !allowed[field] {
			return false
		}
	}
	return true
}

func hasField(fields []string, values ...string) bool {
	for _, field := range fields[1:] {
		for _, value := range values {
			if field == value {
				return true
			}
		}
	}
	return false
}

func hasFieldPrefix(fields []string, prefixes ...string) bool {
	for _, field := range fields[1:] {
		for _, prefix := range prefixes {
			if strings.HasPrefix(field, prefix) {
				return true
			}
		}
	}
	return false
}

func hasAny(value string, candidates ...string) bool {
	for _, candidate := range candidates {
		if strings.Contains(value, candidate) {
			return true
		}
	}
	return false
}
