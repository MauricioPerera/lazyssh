package classify

import "testing"

func TestCommandRisk(t *testing.T) {
	tests := map[string]Risk{"df -h": Read, "hostname -f": Read, "hostname replacement": Write, "date": Read, "date --set=2026-01-01": Write, "rg error /var/log": Read, "rg --pre=formatter error /var/log": Write, "find /var/log -name '*.log'": Read, "find . -exec rm {} +": Destructive, "journalctl -u nginx": Read, "journalctl --vacuum-time=1d": Write, "git status": Read, "systemctl restart nginx": Write, "df -h\nsystemctl reload nginx": Write, "rm -rf /tmp/x": Destructive, "dd if=/dev/zero of=/dev/sda": Destructive, "mkfs.ext4 /dev/sda": Destructive, "sudo -n id": Privileged, "cat /etc/hosts | grep x": Write}
	for command, want := range tests {
		if got := Command(command); got != want {
			t.Errorf("Command(%q) = %s, want %s", command, got, want)
		}
	}
}
