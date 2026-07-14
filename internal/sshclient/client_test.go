package sshclient

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/example/lazyssh/internal/config"
	"golang.org/x/crypto/ssh"
)

func TestBoundedOutputSharesLimitAcrossStreams(t *testing.T) {
	output := newBoundedOutput(5)
	if _, err := (streamWriter{output: output}).Write([]byte("abc")); err != nil {
		t.Fatal(err)
	}
	if _, err := (streamWriter{output: output, stderr: true}).Write([]byte("def")); err != nil {
		t.Fatal(err)
	}
	result := output.result(0)
	if result.Stdout != "abc" || result.Stderr != "de" || !result.Truncated {
		t.Fatalf("unexpected bounded output: %#v", result)
	}
}

func TestAuthenticationUsesPasswordReference(t *testing.T) {
	t.Setenv("TEST_SSH_PASSWORD", "secret")
	auth, closer, err := authentication(config.Host{PasswordRef: "env:TEST_SSH_PASSWORD"})
	if err != nil || closer != nil || len(auth) != 1 {
		t.Fatalf("unexpected password authentication setup: auth=%d closer=%v err=%v", len(auth), closer, err)
	}
}

func TestPinnedHostKeyMismatchDoesNotExposeFingerprints(t *testing.T) {
	_, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(privateKey)
	if err != nil {
		t.Fatal(err)
	}
	err = pinnedHostKey("SHA256:expected")("host", nil, signer.PublicKey())
	if err == nil || err.Error() != "SSH host key mismatch" {
		t.Fatalf("unexpected mismatch error: %v", err)
	}
	if strings.Contains(err.Error(), "SHA256:") {
		t.Fatalf("fingerprint leaked in mismatch error: %v", err)
	}
}

func TestVerifyHostKeyStopsBeforeAuthentication(t *testing.T) {
	_, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(privateKey)
	if err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	server := &ssh.ServerConfig{NoClientAuth: true}
	server.AddHostKey(signer)
	done := make(chan struct{})
	go func() {
		defer close(done)
		connection, err := listener.Accept()
		if err != nil {
			return
		}
		defer connection.Close()
		_, _, _, _ = ssh.NewServerConn(connection, server)
	}()
	host := config.Host{Address: "127.0.0.1", Port: listener.Addr().(*net.TCPAddr).Port, User: "operator", HostKeySHA256: ssh.FingerprintSHA256(signer.PublicKey()), PrivateKey: "unused"}
	result, err := VerifyHostKey(host, time.Second)
	if err != nil || !result.Verified {
		t.Fatalf("host key was not verified: %#v, %v", result, err)
	}
	<-done
}

func TestRunExecutesWithPinnedHostKeyAndPrivateKey(t *testing.T) {
	_, hostPrivateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	hostSigner, err := ssh.NewSignerFromKey(hostPrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	_, clientPrivateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	clientSigner, err := ssh.NewSignerFromKey(clientPrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	privateKeyBlock, err := ssh.MarshalPrivateKey(clientPrivateKey, "")
	if err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(t.TempDir(), "id_ed25519")
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(privateKeyBlock), 0600); err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	server := &ssh.ServerConfig{PublicKeyCallback: func(_ ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
		if string(key.Marshal()) != string(clientSigner.PublicKey().Marshal()) {
			return nil, os.ErrPermission
		}
		return nil, nil
	}}
	server.AddHostKey(hostSigner)
	done := make(chan error, 1)
	go func() {
		connection, err := listener.Accept()
		if err != nil {
			done <- err
			return
		}
		defer connection.Close()
		_, channels, requests, err := ssh.NewServerConn(connection, server)
		if err != nil {
			done <- err
			return
		}
		go ssh.DiscardRequests(requests)
		for channel := range channels {
			if channel.ChannelType() != "session" {
				_ = channel.Reject(ssh.UnknownChannelType, "session required")
				continue
			}
			session, requests, err := channel.Accept()
			if err != nil {
				done <- err
				return
			}
			for request := range requests {
				if request.Type != "exec" {
					_ = request.Reply(false, nil)
					continue
				}
				_ = request.Reply(true, nil)
				_, _ = session.Write([]byte("healthy\n"))
				_, _ = session.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{0}))
				_ = session.Close()
				done <- nil
				return
			}
		}
		done <- nil
	}()
	host := config.Host{Address: "127.0.0.1", Port: listener.Addr().(*net.TCPAddr).Port, User: "operator", HostKeySHA256: ssh.FingerprintSHA256(hostSigner.PublicKey()), PrivateKey: keyPath}
	output, err := Run(context.Background(), host, "df -h", 1024)
	if err != nil {
		t.Fatal(err)
	}
	if output.Stdout != "healthy\n" || output.ExitCode != 0 || output.Truncated {
		t.Fatalf("unexpected SSH output: %#v", output)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestRunExecutesWithPasswordReference(t *testing.T) {
	_, hostPrivateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	hostSigner, err := ssh.NewSignerFromKey(hostPrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	server := &ssh.ServerConfig{PasswordCallback: func(_ ssh.ConnMetadata, password []byte) (*ssh.Permissions, error) {
		if string(password) != "test-password" {
			return nil, os.ErrPermission
		}
		return nil, nil
	}}
	server.AddHostKey(hostSigner)
	done := make(chan error, 1)
	go func() {
		connection, err := listener.Accept()
		if err != nil {
			done <- err
			return
		}
		defer connection.Close()
		_, channels, requests, err := ssh.NewServerConn(connection, server)
		if err != nil {
			done <- err
			return
		}
		go ssh.DiscardRequests(requests)
		for channel := range channels {
			if channel.ChannelType() != "session" {
				_ = channel.Reject(ssh.UnknownChannelType, "session required")
				continue
			}
			session, requests, err := channel.Accept()
			if err != nil {
				done <- err
				return
			}
			for request := range requests {
				if request.Type != "exec" {
					_ = request.Reply(false, nil)
					continue
				}
				_ = request.Reply(true, nil)
				_, _ = session.Write([]byte("password-authenticated\n"))
				_, _ = session.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{0}))
				_ = session.Close()
				done <- nil
				return
			}
		}
		done <- nil
	}()
	t.Setenv("TEST_SSH_PASSWORD", "test-password")
	host := config.Host{Address: "127.0.0.1", Port: listener.Addr().(*net.TCPAddr).Port, User: "operator", HostKeySHA256: ssh.FingerprintSHA256(hostSigner.PublicKey()), PasswordRef: "env:TEST_SSH_PASSWORD"}
	output, err := Run(context.Background(), host, "df -h", 1024)
	if err != nil {
		t.Fatal(err)
	}
	if output.Stdout != "password-authenticated\n" || output.ExitCode != 0 || output.Truncated {
		t.Fatalf("unexpected SSH output: %#v", output)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestRunCancelsDuringSSHHandshake(t *testing.T) {
	_, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	privateKeyBlock, err := ssh.MarshalPrivateKey(privateKey, "")
	if err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(t.TempDir(), "id_ed25519")
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(privateKeyBlock), 0600); err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	serverDone := make(chan struct{})
	go func() {
		defer close(serverDone)
		connection, err := listener.Accept()
		if err != nil {
			return
		}
		defer connection.Close()
		buffer := make([]byte, 256)
		for {
			if _, err := connection.Read(buffer); err != nil {
				return
			}
		}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	host := config.Host{Address: "127.0.0.1", Port: listener.Addr().(*net.TCPAddr).Port, User: "operator", HostKeySHA256: "SHA256:unused", PrivateKey: keyPath}
	started := time.Now()
	_, err = Run(ctx, host, "df -h", 1024)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected handshake timeout, got %v", err)
	}
	if elapsed := time.Since(started); elapsed > time.Second {
		t.Fatalf("handshake cancellation was too slow: %v", elapsed)
	}
	<-serverDone
}

func TestVerifyHostKeyTimesOutDuringHandshake(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	serverDone := make(chan struct{})
	go func() {
		defer close(serverDone)
		connection, err := listener.Accept()
		if err != nil {
			return
		}
		defer connection.Close()
		buffer := make([]byte, 256)
		for {
			if _, err := connection.Read(buffer); err != nil {
				return
			}
		}
	}()
	host := config.Host{Address: "127.0.0.1", Port: listener.Addr().(*net.TCPAddr).Port, User: "operator", HostKeySHA256: "SHA256:unused", PrivateKey: "unused"}
	started := time.Now()
	if _, err := VerifyHostKey(host, 50*time.Millisecond); err == nil {
		t.Fatal("expected handshake timeout")
	}
	if elapsed := time.Since(started); elapsed > time.Second {
		t.Fatalf("host check timeout was too slow: %v", elapsed)
	}
	<-serverDone
}

func TestScanHostKeyDoesNotTrustButReturnsFingerprint(t *testing.T) {
	_, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(privateKey)
	if err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	server := &ssh.ServerConfig{NoClientAuth: true}
	server.AddHostKey(signer)
	done := make(chan struct{})
	go func() {
		defer close(done)
		connection, err := listener.Accept()
		if err != nil {
			return
		}
		defer connection.Close()
		_, _, _, _ = ssh.NewServerConn(connection, server)
	}()
	port := listener.Addr().(*net.TCPAddr).Port
	fingerprint, err := ScanHostKey("127.0.0.1", port, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if fingerprint.SHA256 != ssh.FingerprintSHA256(signer.PublicKey()) {
		t.Fatalf("unexpected fingerprint: %s", fingerprint.SHA256)
	}
	if fingerprint.KeyType != signer.PublicKey().Type() || !fingerprint.VerificationRequired {
		t.Fatalf("unexpected scan result: %#v", fingerprint)
	}
	<-done
}
