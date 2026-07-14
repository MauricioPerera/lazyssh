package sshclient

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"sync"
	"time"

	"github.com/example/lazyssh/internal/config"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

type Output struct {
	Stdout, Stderr string
	ExitCode       int
	Truncated      bool
}

const DefaultMaxOutputBytes = 1024 * 1024

type HostFingerprint struct {
	Address              string `json:"address"`
	Port                 int    `json:"port"`
	KeyType              string `json:"key_type"`
	SHA256               string `json:"sha256"`
	VerificationRequired bool   `json:"verification_required"`
}

type HostCheck struct {
	Verified bool `json:"verified"`
}

// ScanHostKey reads a presented key but never trusts or persists it. Callers must verify it out of band.
func ScanHostKey(address string, port int, timeout time.Duration) (HostFingerprint, error) {
	timeout = normalizeTimeout(timeout)
	if port == 0 {
		port = 22
	}
	endpoint := net.JoinHostPort(address, fmt.Sprintf("%d", port))
	connection, err := net.DialTimeout("tcp", endpoint, timeout)
	if err != nil {
		return HostFingerprint{}, fmt.Errorf("dial SSH endpoint: %w", err)
	}
	defer connection.Close()
	if err := connection.SetDeadline(time.Now().Add(timeout)); err != nil {
		return HostFingerprint{}, fmt.Errorf("set SSH handshake deadline: %w", err)
	}
	var captured ssh.PublicKey
	stop := errors.New("host key captured")
	clientConfig := &ssh.ClientConfig{User: "lazyssh-fingerprint", HostKeyCallback: func(_ string, _ net.Addr, key ssh.PublicKey) error { captured = key; return stop }, Timeout: timeout}
	_, _, _, err = ssh.NewClientConn(connection, endpoint, clientConfig)
	if captured != nil {
		return HostFingerprint{Address: address, Port: port, KeyType: captured.Type(), SHA256: ssh.FingerprintSHA256(captured), VerificationRequired: true}, nil
	}
	if err != nil && !errors.Is(err, stop) {
		return HostFingerprint{}, fmt.Errorf("read SSH host key: %w", err)
	}
	return HostFingerprint{}, fmt.Errorf("SSH endpoint did not present a host key")
}

// VerifyHostKey checks the configured pin during SSH handshake, then stops
// before authentication or command execution.
func VerifyHostKey(host config.Host, timeout time.Duration) (HostCheck, error) {
	timeout = normalizeTimeout(timeout)
	connection, err := net.DialTimeout("tcp", host.Endpoint(), timeout)
	if err != nil {
		return HostCheck{}, fmt.Errorf("dial SSH endpoint: %w", err)
	}
	defer connection.Close()
	if err := connection.SetDeadline(time.Now().Add(timeout)); err != nil {
		return HostCheck{}, fmt.Errorf("set SSH handshake deadline: %w", err)
	}
	verified := false
	stop := errors.New("host key verified")
	clientConfig := &ssh.ClientConfig{User: "lazyssh-check", Timeout: timeout, HostKeyCallback: func(_ string, _ net.Addr, key ssh.PublicKey) error {
		if ssh.FingerprintSHA256(key) != host.HostKeySHA256 {
			return errors.New("SSH host key mismatch")
		}
		verified = true
		return stop
	}}
	_, _, _, err = ssh.NewClientConn(connection, host.Endpoint(), clientConfig)
	if verified && errors.Is(err, stop) {
		return HostCheck{Verified: true}, nil
	}
	if err != nil {
		return HostCheck{}, fmt.Errorf("verify SSH host key: %w", err)
	}
	return HostCheck{}, fmt.Errorf("SSH endpoint did not present a host key")
}

func normalizeTimeout(timeout time.Duration) time.Duration {
	if timeout <= 0 {
		return 10 * time.Second
	}
	return timeout
}

func Run(ctx context.Context, host config.Host, command string, maxOutputBytes int) (Output, error) {
	if maxOutputBytes <= 0 {
		maxOutputBytes = DefaultMaxOutputBytes
	}
	auth, closer, err := authentication(host)
	if err != nil {
		return Output{}, err
	}
	if closer != nil {
		defer closer.Close()
	}
	connectionTimeout := 10 * time.Second
	if deadline, ok := ctx.Deadline(); ok {
		remaining := time.Until(deadline)
		if remaining <= 0 {
			return Output{}, ctx.Err()
		}
		if remaining < connectionTimeout {
			connectionTimeout = remaining
		}
	}
	endpoint := host.Endpoint()
	dialer := net.Dialer{Timeout: connectionTimeout}
	connection, err := dialer.DialContext(ctx, "tcp", endpoint)
	if err != nil {
		return Output{}, fmt.Errorf("ssh dial: %w", err)
	}
	clientConfig := &ssh.ClientConfig{User: host.User, Auth: auth, HostKeyCallback: pinnedHostKey(host.HostKeySHA256), Timeout: connectionTimeout}
	if err := connection.SetDeadline(time.Now().Add(connectionTimeout)); err != nil {
		_ = connection.Close()
		return Output{}, fmt.Errorf("set SSH handshake deadline: %w", err)
	}
	stopHandshake := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			_ = connection.Close()
		case <-stopHandshake:
		}
	}()
	clientConnection, channels, requests, err := ssh.NewClientConn(connection, endpoint, clientConfig)
	close(stopHandshake)
	if err != nil {
		_ = connection.Close()
		if ctx.Err() != nil {
			return Output{}, ctx.Err()
		}
		return Output{}, fmt.Errorf("ssh dial: %w", err)
	}
	if err := connection.SetDeadline(time.Time{}); err != nil {
		_ = clientConnection.Close()
		return Output{}, fmt.Errorf("clear SSH handshake deadline: %w", err)
	}
	client := ssh.NewClient(clientConnection, channels, requests)
	defer client.Close()
	session, err := client.NewSession()
	if err != nil {
		return Output{}, fmt.Errorf("open SSH session: %w", err)
	}
	defer session.Close()
	outputBuffer := newBoundedOutput(maxOutputBytes)
	session.Stdout = streamWriter{output: outputBuffer}
	session.Stderr = streamWriter{output: outputBuffer, stderr: true}
	done := make(chan error, 1)
	go func() { done <- session.Run(command) }()
	select {
	case err = <-done:
		output := outputBuffer.result(0)
		if exitErr, ok := err.(*ssh.ExitError); ok {
			output.ExitCode = exitErr.ExitStatus()
			return output, nil
		}
		if err != nil {
			return output, fmt.Errorf("run remote command: %w", err)
		}
		return output, nil
	case <-ctx.Done():
		_ = session.Close()
		return outputBuffer.result(0), ctx.Err()
	}
}

type boundedOutput struct {
	mutex          sync.Mutex
	stdout, stderr bytes.Buffer
	remaining      int
	truncated      bool
}
type streamWriter struct {
	output *boundedOutput
	stderr bool
}

func newBoundedOutput(limit int) *boundedOutput { return &boundedOutput{remaining: limit} }

func (w streamWriter) Write(data []byte) (int, error) {
	w.output.mutex.Lock()
	defer w.output.mutex.Unlock()
	accepted := len(data)
	if accepted > w.output.remaining {
		accepted = w.output.remaining
		w.output.truncated = true
	}
	if accepted > 0 {
		if w.stderr {
			_, _ = w.output.stderr.Write(data[:accepted])
		} else {
			_, _ = w.output.stdout.Write(data[:accepted])
		}
		w.output.remaining -= accepted
	}
	if accepted < len(data) {
		w.output.truncated = true
	}
	return len(data), nil
}

func (o *boundedOutput) result(exitCode int) Output {
	o.mutex.Lock()
	defer o.mutex.Unlock()
	return Output{Stdout: o.stdout.String(), Stderr: o.stderr.String(), ExitCode: exitCode, Truncated: o.truncated}
}

func authentication(host config.Host) ([]ssh.AuthMethod, io.Closer, error) {
	if host.PasswordRef != "" {
		password, err := host.Password()
		if err != nil {
			return nil, nil, err
		}
		return []ssh.AuthMethod{ssh.Password(password)}, nil, nil
	}
	if host.SSHAgent {
		socket := os.Getenv("SSH_AUTH_SOCK")
		if socket == "" {
			return nil, nil, fmt.Errorf("ssh_agent is enabled but SSH_AUTH_SOCK is unset")
		}
		connection, err := net.Dial("unix", socket)
		if err != nil {
			return nil, nil, fmt.Errorf("connect to ssh-agent: %w", err)
		}
		signers, err := agent.NewClient(connection).Signers()
		if err != nil {
			connection.Close()
			return nil, nil, fmt.Errorf("read ssh-agent signers: %w", err)
		}
		if len(signers) == 0 {
			connection.Close()
			return nil, nil, fmt.Errorf("ssh-agent has no identities")
		}
		return []ssh.AuthMethod{ssh.PublicKeys(signers...)}, connection, nil
	}
	key, err := host.PrivateKeyBytes()
	if err != nil {
		return nil, nil, err
	}
	signer, err := ssh.ParsePrivateKey(key)
	if err != nil {
		return nil, nil, fmt.Errorf("parse private key: %w", err)
	}
	if host.Certificate != "" {
		data, err := os.ReadFile(host.Certificate)
		if err != nil {
			return nil, nil, fmt.Errorf("read SSH certificate: %w", err)
		}
		publicKey, _, _, _, err := ssh.ParseAuthorizedKey(data)
		if err != nil {
			return nil, nil, fmt.Errorf("parse SSH certificate: %w", err)
		}
		certificate, ok := publicKey.(*ssh.Certificate)
		if !ok {
			return nil, nil, fmt.Errorf("configured certificate is not an SSH certificate")
		}
		signer, err = ssh.NewCertSigner(certificate, signer)
		if err != nil {
			return nil, nil, fmt.Errorf("combine SSH certificate with signer: %w", err)
		}
	}
	return []ssh.AuthMethod{ssh.PublicKeys(signer)}, nil, nil
}

func pinnedHostKey(expected string) ssh.HostKeyCallback {
	return func(_ string, _ net.Addr, key ssh.PublicKey) error {
		if ssh.FingerprintSHA256(key) != expected {
			return errors.New("SSH host key mismatch")
		}
		return nil
	}
}
