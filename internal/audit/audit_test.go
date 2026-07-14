package audit

import (
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestVerifyDetectsTampering(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	for _, host := range []string{"one", "two"} {
		if err := Append(path, Entry{ExecutionID: host, At: time.Now().UTC(), Host: host, Command: "df -h", Risk: "read", OK: true}); err != nil {
			t.Fatal(err)
		}
	}
	if report := Verify(path); !report.OK || report.Entries != 2 {
		t.Fatalf("unexpected valid report: %#v", report)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(strings.Replace(string(data), `"host":"one"`, `"host":"evil"`, 1)), 0600); err != nil {
		t.Fatal(err)
	}
	if report := Verify(path); report.OK {
		t.Fatal("tampering was not detected")
	}
}

func TestConcurrentAppendPreservesHashChain(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	const entries = 20
	errors := make(chan error, entries)
	var group sync.WaitGroup
	for i := 0; i < entries; i++ {
		group.Add(1)
		go func() {
			defer group.Done()
			errors <- Append(path, Entry{ExecutionID: "parallel", At: time.Now().UTC(), Host: "host", Command: "df -h", Risk: "read", OK: true})
		}()
	}
	group.Wait()
	close(errors)
	for err := range errors {
		if err != nil {
			t.Fatal(err)
		}
	}
	if report := Verify(path); !report.OK || report.Entries != entries {
		t.Fatalf("concurrent appends corrupted audit chain: %#v", report)
	}
}

func TestAuditLockFailureWithoutLockPathStillTimesOut(t *testing.T) {
	previousOpen, previousStat := openAuditLockFile, statAuditLockPath
	previousTimeout, previousRetry := auditLockTimeout, auditLockRetry
	t.Cleanup(func() {
		openAuditLockFile, statAuditLockPath = previousOpen, previousStat
		auditLockTimeout, auditLockRetry = previousTimeout, previousRetry
	})
	openAuditLockFile = func(string, int, os.FileMode) (*os.File, error) { return nil, os.ErrPermission }
	statAuditLockPath = func(string) (os.FileInfo, error) { return nil, os.ErrNotExist }
	auditLockTimeout = 25 * time.Millisecond
	auditLockRetry = time.Millisecond
	started := time.Now()
	if _, err := acquireAppendLock(filepath.Join(t.TempDir(), "audit.jsonl")); err == nil {
		t.Fatal("lock acquisition unexpectedly succeeded")
	}
	if elapsed := time.Since(started); elapsed > time.Second {
		t.Fatalf("lock acquisition did not honor its deadline: %s", elapsed)
	}
}

func TestRecentReturnsVerifiedTail(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	for _, id := range []string{"one", "two", "three"} {
		if err := Append(path, Entry{ExecutionID: id, At: time.Now().UTC(), Host: "host", Command: "uptime", Risk: "read", OK: true}); err != nil {
			t.Fatal(err)
		}
	}
	entries, err := Recent(path, 2)
	if err != nil || len(entries) != 2 || entries[0].ExecutionID != "two" || entries[1].ExecutionID != "three" {
		t.Fatalf("unexpected recent entries: %#v, %v", entries, err)
	}
}
