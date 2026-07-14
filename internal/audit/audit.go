package audit

import (
	"bufio"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"time"
)

var secretAssignment = regexp.MustCompile(`(?i)(password|token|secret|apikey|api_key)=\S+`)

var (
	openAuditLockFile = os.OpenFile
	statAuditLockPath = os.Stat
	auditLockTimeout  = 5 * time.Second
	auditLockRetry    = 10 * time.Millisecond
)

type Entry struct {
	ExecutionID  string    `json:"execution_id"`
	Event        string    `json:"event,omitempty"`
	At           time.Time `json:"at"`
	Host         string    `json:"host"`
	Command      string    `json:"command"`
	Risk         string    `json:"risk"`
	DryRun       bool      `json:"dry_run"`
	OK           bool      `json:"ok"`
	ErrorCode    string    `json:"error_code,omitempty"`
	PreviousHash string    `json:"previous_hash"`
	EntryHash    string    `json:"entry_hash"`
}

type Report struct {
	OK       bool   `json:"ok"`
	Entries  int    `json:"entries"`
	LastHash string `json:"last_hash,omitempty"`
	Error    string `json:"error,omitempty"`
}

func Append(path string, entry Entry) error {
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	lock, err := acquireAppendLock(path)
	if err != nil {
		return err
	}
	defer func() {
		_ = lock.Close()
		_ = os.Remove(lock.Name())
	}()
	previous, err := lastHash(path)
	if err != nil {
		return err
	}
	file, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	defer file.Close()
	entry.Command = secretAssignment.ReplaceAllString(entry.Command, "$1=[REDACTED]")
	entry.PreviousHash = previous
	entry.EntryHash = hash(entry)
	return json.NewEncoder(file).Encode(entry)
}

// acquireAppendLock serializes hash-chain updates across processes. A lock
// timeout fails closed instead of risking two entries with the same predecessor.
func acquireAppendLock(path string) (*os.File, error) {
	lockPath := path + ".lock"
	deadline := time.Now().Add(auditLockTimeout)
	for {
		lock, err := openAuditLockFile(lockPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if err == nil {
			return lock, nil
		}
		// Windows may return access denied for an existing O_EXCL lock rather
		// than reporting it as already existing, so confirm the lock path.
		if _, statErr := statAuditLockPath(lockPath); statErr != nil && !os.IsNotExist(statErr) {
			return nil, fmt.Errorf("acquire audit lock: %w", err)
		}
		if time.Now().After(deadline) {
			return nil, fmt.Errorf("audit append is busy")
		}
		time.Sleep(auditLockRetry)
	}
}

// Verify checks the local JSONL audit log's hash chain and reports its last valid hash.
func Verify(path string) Report {
	file, err := os.Open(path)
	if os.IsNotExist(err) {
		return Report{OK: true}
	}
	if err != nil {
		return Report{Error: err.Error()}
	}
	defer file.Close()
	return verify(file)
}

// Recent returns the latest verified audit entries, oldest to newest. It
// refuses to display a chain whose integrity cannot be verified.
func Recent(path string, limit int) ([]Entry, error) {
	if limit <= 0 {
		return []Entry{}, nil
	}
	report := Verify(path)
	if !report.OK {
		return nil, fmt.Errorf("audit chain is invalid: %s", report.Error)
	}
	file, err := os.Open(path)
	if os.IsNotExist(err) {
		return []Entry{}, nil
	}
	if err != nil {
		return nil, err
	}
	defer file.Close()
	entries := make([]Entry, 0, limit)
	scanner := bufio.NewScanner(file)
	scanner.Buffer(make([]byte, 64*1024), 4*1024*1024)
	for scanner.Scan() {
		var entry Entry
		if err := json.Unmarshal(scanner.Bytes(), &entry); err != nil {
			return nil, fmt.Errorf("read audit entry: %w", err)
		}
		entries = append(entries, entry)
		if len(entries) > limit {
			entries = entries[1:]
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	return entries, nil
}

func lastHash(path string) (string, error) {
	file, err := os.Open(path)
	if os.IsNotExist(err) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	defer file.Close()
	report := verify(file)
	if !report.OK {
		return "", fmt.Errorf("refusing to append to invalid audit chain: %s", report.Error)
	}
	return report.LastHash, nil
}

func verify(reader io.Reader) Report {
	scanner := bufio.NewScanner(reader)
	scanner.Buffer(make([]byte, 64*1024), 4*1024*1024)
	previous := ""
	count := 0
	for scanner.Scan() {
		count++
		var entry Entry
		if err := json.Unmarshal(scanner.Bytes(), &entry); err != nil {
			return Report{Entries: count - 1, LastHash: previous, Error: fmt.Sprintf("entry %d is invalid JSON", count)}
		}
		if entry.PreviousHash != previous || entry.EntryHash == "" || entry.EntryHash != hash(entry) {
			return Report{Entries: count - 1, LastHash: previous, Error: fmt.Sprintf("entry %d failed hash-chain verification", count)}
		}
		previous = entry.EntryHash
	}
	if err := scanner.Err(); err != nil {
		return Report{Entries: count, LastHash: previous, Error: err.Error()}
	}
	return Report{OK: true, Entries: count, LastHash: previous}
}

func hash(entry Entry) string {
	entry.EntryHash = ""
	payload, _ := json.Marshal(struct {
		ExecutionID  string    `json:"execution_id"`
		Event        string    `json:"event,omitempty"`
		At           time.Time `json:"at"`
		Host         string    `json:"host"`
		Command      string    `json:"command"`
		Risk         string    `json:"risk"`
		DryRun       bool      `json:"dry_run"`
		OK           bool      `json:"ok"`
		ErrorCode    string    `json:"error_code,omitempty"`
		PreviousHash string    `json:"previous_hash"`
	}{entry.ExecutionID, entry.Event, entry.At, entry.Host, entry.Command, entry.Risk, entry.DryRun, entry.OK, entry.ErrorCode, entry.PreviousHash})
	sum := sha256.Sum256(payload)
	return fmt.Sprintf("sha256:%x", sum[:])
}
