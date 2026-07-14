package approval

import (
	"sync"
	"testing"
	"time"
)

func TestApprovalCanBeConsumedOnlyOnceForExactPlan(t *testing.T) {
	dir := t.TempDir()
	key := []byte("separate-test-key")
	request, err := Create(dir, "prod", "systemctl reload nginx", "write", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Activate(dir, request.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := Approve(dir, request.ID, key); err != nil {
		t.Fatal(err)
	}
	if err := Consume(dir, request.ID, "prod", "systemctl reload nginx", "write", key); err != nil {
		t.Fatal(err)
	}
	if err := Consume(dir, request.ID, "prod", "systemctl reload nginx", "write", key); err == nil {
		t.Fatal("approval was reused")
	}
}

func TestConcurrentConsumeAllowsExactlyOneUse(t *testing.T) {
	dir := t.TempDir()
	key := []byte("approval-key")
	request, err := Create(dir, "prod", "systemctl reload nginx", "write", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Activate(dir, request.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := Approve(dir, request.ID, key); err != nil {
		t.Fatal(err)
	}
	results := make(chan error, 2)
	var group sync.WaitGroup
	for range 2 {
		group.Add(1)
		go func() {
			defer group.Done()
			results <- Consume(dir, request.ID, "prod", "systemctl reload nginx", "write", key)
		}()
	}
	group.Wait()
	close(results)
	successes := 0
	for result := range results {
		if result == nil {
			successes++
		}
	}
	if successes != 1 {
		t.Fatalf("expected exactly one successful consume, got %d", successes)
	}
}

func TestInvalidatedApprovalCannotBeConsumed(t *testing.T) {
	dir := t.TempDir()
	key := []byte("approval-key")
	request, err := Create(dir, "prod", "systemctl reload nginx", "write", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Activate(dir, request.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := Approve(dir, request.ID, key); err != nil {
		t.Fatal(err)
	}
	if err := Invalidate(dir, request.ID); err != nil {
		t.Fatal(err)
	}
	if err := Consume(dir, request.ID, "prod", "systemctl reload nginx", "write", key); err == nil {
		t.Fatal("invalidated approval was consumed")
	}
}

func TestInactiveApprovalCannotBeApprovedOrConsumed(t *testing.T) {
	dir := t.TempDir()
	key := []byte("approval-key")
	request, err := Create(dir, "prod", "systemctl reload nginx", "write", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Approve(dir, request.ID, key); err == nil {
		t.Fatal("unaudited approval was approved")
	}
	if err := Consume(dir, request.ID, "prod", "systemctl reload nginx", "write", key); err == nil {
		t.Fatal("unaudited approval was consumed")
	}
}
