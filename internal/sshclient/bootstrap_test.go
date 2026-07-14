package sshclient

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

func TestBootstrapKeyInstallsPublicKeyAndStoresPrivateKey(t *testing.T) {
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
		if string(password) != "bootstrap-password" {
			return nil, os.ErrPermission
		}
		return nil, nil
	}}
	server.AddHostKey(hostSigner)
	commandSeen := make(chan string, 1)
	done := make(chan error, 1)
	go func() {
		for attempt := 0; attempt < 2; attempt++ {
			connection, err := listener.Accept()
			if err != nil {
				done <- err
				return
			}
			serverConnection, channels, requests, err := ssh.NewServerConn(connection, server)
			if attempt == 0 {
				if serverConnection != nil {
					_ = serverConnection.Close()
				}
				_ = connection.Close()
				continue
			}
			if err != nil {
				_ = connection.Close()
				done <- err
				return
			}
			defer serverConnection.Close()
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
					commandSeen <- string(request.Payload)
					_ = request.Reply(true, nil)
					_, _ = session.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{0}))
					_ = session.Close()
					done <- nil
					return
				}
			}
		}
		done <- nil
	}()
	keyPath := filepath.Join(t.TempDir(), "agent_ed25519")
	result, err := BootstrapKey(context.Background(), BootstrapOptions{Address: "127.0.0.1", Port: listener.Addr().(*net.TCPAddr).Port, User: "root", Password: "bootstrap-password", PrivateKeyPath: keyPath, ExpectedHostKeySHA256: ssh.FingerprintSHA256(hostSigner.PublicKey()), Timeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	if result.HostKeySHA256 != ssh.FingerprintSHA256(hostSigner.PublicKey()) || result.PrivateKey != keyPath {
		t.Fatalf("unexpected bootstrap result: %#v", result)
	}
	if data, err := os.ReadFile(keyPath); err != nil || !strings.Contains(string(data), "OPENSSH PRIVATE KEY") {
		t.Fatalf("private key was not stored safely: %v", err)
	}
	if command := <-commandSeen; !strings.Contains(command, "authorized_keys") {
		t.Fatalf("bootstrap did not install an authorized key: %q", command)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}
