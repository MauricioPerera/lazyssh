package approval

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

type Request struct {
	ID            string     `json:"id"`
	Host          string     `json:"host"`
	CommandHash   string     `json:"command_hash"`
	Risk          string     `json:"risk"`
	CreatedAt     time.Time  `json:"created_at"`
	ExpiresAt     time.Time  `json:"expires_at"`
	AuditedAt     *time.Time `json:"audited_at,omitempty"`
	ApprovedAt    *time.Time `json:"approved_at,omitempty"`
	UsedAt        *time.Time `json:"used_at,omitempty"`
	InvalidatedAt *time.Time `json:"invalidated_at,omitempty"`
	Signature     string     `json:"signature,omitempty"`
}

func Directory(auditPath string) string { return filepath.Join(filepath.Dir(auditPath), "approvals") }

func CommandHash(command string) string {
	sum := sha256.Sum256([]byte(command))
	return "sha256:" + hex.EncodeToString(sum[:])
}

func Create(directory, host, command, risk string, lifetime time.Duration) (Request, error) {
	bytes := make([]byte, 12)
	if _, err := rand.Read(bytes); err != nil {
		return Request{}, err
	}
	now := time.Now().UTC()
	request := Request{ID: "apr-" + hex.EncodeToString(bytes), Host: host, CommandHash: CommandHash(command), Risk: risk, CreatedAt: now, ExpiresAt: now.Add(lifetime)}
	return request, save(directory, request)
}

// Activate makes a newly-created request eligible for human approval only after
// its creation event has been durably recorded in the audit chain.
func Activate(directory, id string) (Request, error) {
	lock, err := acquireLock(directory, id)
	if err != nil {
		return Request{}, err
	}
	defer func() { _ = os.Remove(lock) }()
	request, err := load(directory, id)
	if err != nil {
		return Request{}, err
	}
	if request.AuditedAt != nil || request.ApprovedAt != nil || request.UsedAt != nil || request.InvalidatedAt != nil {
		return Request{}, fmt.Errorf("approval is no longer pending audit activation")
	}
	now := time.Now().UTC()
	request.AuditedAt = &now
	if err := save(directory, request); err != nil {
		return Request{}, err
	}
	return request, nil
}

// Delete removes an inactive request when its surrounding transaction cannot
// be safely recorded. It deliberately refuses to remove active, approved, or used plans.
func Delete(directory, id string) error {
	lock, err := acquireLock(directory, id)
	if err != nil {
		return err
	}
	defer func() {
		_ = os.Remove(lock)
	}()
	request, err := load(directory, id)
	if err != nil {
		return err
	}
	if request.AuditedAt != nil || request.ApprovedAt != nil || request.UsedAt != nil {
		return fmt.Errorf("refusing to delete an active, approved, or used approval")
	}
	return os.Remove(filepath.Join(directory, id+".json"))
}

// Invalidate makes a request permanently unusable when an adjacent security
// control, such as audit recording, fails after approval.
func Invalidate(directory, id string) error {
	lock, err := acquireLock(directory, id)
	if err != nil {
		return err
	}
	defer func() {
		_ = os.Remove(lock)
	}()
	request, err := load(directory, id)
	if err != nil {
		return err
	}
	if request.UsedAt != nil || request.InvalidatedAt != nil {
		return fmt.Errorf("approval is no longer active")
	}
	now := time.Now().UTC()
	request.InvalidatedAt = &now
	return save(directory, request)
}

func Approve(directory, id string, key []byte) (Request, error) {
	lock, err := acquireLock(directory, id)
	if err != nil {
		return Request{}, err
	}
	defer os.Remove(lock)
	request, err := load(directory, id)
	if err != nil {
		return Request{}, err
	}
	if request.AuditedAt == nil || request.UsedAt != nil || request.InvalidatedAt != nil || time.Now().UTC().After(request.ExpiresAt) {
		return Request{}, fmt.Errorf("approval is no longer active")
	}
	now := time.Now().UTC()
	request.ApprovedAt = &now
	request.Signature = sign(request, key)
	return request, save(directory, request)
}

func Consume(directory, id, host, command, risk string, key []byte) error {
	lock, err := acquireLock(directory, id)
	if err != nil {
		return err
	}
	defer os.Remove(lock)
	request, err := load(directory, id)
	if err != nil {
		return err
	}
	if request.UsedAt != nil || request.InvalidatedAt != nil || request.ApprovedAt == nil || time.Now().UTC().After(request.ExpiresAt) {
		return fmt.Errorf("approval is not active")
	}
	if request.Host != host || request.Risk != risk || request.CommandHash != CommandHash(command) {
		return fmt.Errorf("approval does not match this execution plan")
	}
	if subtle.ConstantTimeCompare([]byte(sign(request, key)), []byte(request.Signature)) != 1 {
		return fmt.Errorf("approval signature is invalid")
	}
	now := time.Now().UTC()
	request.UsedAt = &now
	return save(directory, request)
}

func save(directory string, request Request) error {
	if err := os.MkdirAll(directory, 0700); err != nil {
		return err
	}
	data, err := json.Marshal(request)
	if err != nil {
		return err
	}
	temporary := filepath.Join(directory, "."+request.ID+".tmp")
	if err := os.WriteFile(temporary, data, 0600); err != nil {
		return err
	}
	return os.Rename(temporary, filepath.Join(directory, request.ID+".json"))
}

func load(directory, id string) (Request, error) {
	data, err := os.ReadFile(filepath.Join(directory, id+".json"))
	if err != nil {
		return Request{}, err
	}
	var request Request
	if err := json.Unmarshal(data, &request); err != nil {
		return Request{}, err
	}
	if request.ID != id {
		return Request{}, fmt.Errorf("approval ID does not match file")
	}
	return request, nil
}

func acquireLock(directory, id string) (string, error) {
	if err := os.MkdirAll(directory, 0700); err != nil {
		return "", err
	}
	path := filepath.Join(directory, "."+id+".lock")
	file, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return "", fmt.Errorf("approval is busy or unavailable: %w", err)
	}
	return path, file.Close()
}

func sign(request Request, key []byte) string {
	data, _ := json.Marshal(struct {
		ID, Host, CommandHash, Risk string
		CreatedAt, ExpiresAt        time.Time
	}{request.ID, request.Host, request.CommandHash, request.Risk, request.CreatedAt, request.ExpiresAt})
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write(data)
	return "hmac-sha256:" + hex.EncodeToString(mac.Sum(nil))
}
