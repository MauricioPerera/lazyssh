package sshclient

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
)

type BootstrapOptions struct {
	Address, User, Password, PrivateKeyPath, ExpectedHostKeySHA256 string
	Port                                                           int
	Timeout                                                        time.Duration
}

type BootstrapResult struct {
	Address       string `json:"address"`
	Port          int    `json:"port"`
	User          string `json:"user"`
	HostKeySHA256 string `json:"host_key_sha256"`
	PrivateKey    string `json:"private_key"`
}

// BootstrapKey performs an explicit first-use enrollment: it reads the
// presented host key, authenticates with a password, installs a new public key,
// and stores the paired private key locally with restrictive permissions.
func BootstrapKey(ctx context.Context, options BootstrapOptions) (BootstrapResult, error) {
	if strings.TrimSpace(options.Address) == "" || strings.TrimSpace(options.User) == "" || options.Password == "" || strings.TrimSpace(options.PrivateKeyPath) == "" {
		return BootstrapResult{}, fmt.Errorf("address, user, password, and private key path are required")
	}
	options.Timeout = normalizeTimeout(options.Timeout)
	fingerprint, err := ScanHostKey(options.Address, options.Port, options.Timeout)
	if err != nil {
		return BootstrapResult{}, err
	}
	if options.ExpectedHostKeySHA256 != "" && fingerprint.SHA256 != options.ExpectedHostKeySHA256 {
		return BootstrapResult{}, fmt.Errorf("SSH host key changed since first-use confirmation")
	}
	if err := os.MkdirAll(filepath.Dir(options.PrivateKeyPath), 0700); err != nil {
		return BootstrapResult{}, fmt.Errorf("create key directory: %w", err)
	}
	privateFile, err := os.OpenFile(options.PrivateKeyPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if os.IsExist(err) {
		return BootstrapResult{}, fmt.Errorf("refusing to overwrite existing private key")
	}
	if err != nil {
		return BootstrapResult{}, fmt.Errorf("create private key: %w", err)
	}
	removePrivateKey := true
	defer func() {
		if removePrivateKey {
			_ = os.Remove(options.PrivateKeyPath)
		}
	}()
	_, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		_ = privateFile.Close()
		return BootstrapResult{}, fmt.Errorf("generate private key: %w", err)
	}
	privateBlock, err := ssh.MarshalPrivateKey(privateKey, "")
	if err != nil {
		_ = privateFile.Close()
		return BootstrapResult{}, fmt.Errorf("encode private key: %w", err)
	}
	if _, err := privateFile.Write(pem.EncodeToMemory(privateBlock)); err != nil {
		_ = privateFile.Close()
		return BootstrapResult{}, fmt.Errorf("write private key: %w", err)
	}
	if err := privateFile.Close(); err != nil {
		return BootstrapResult{}, fmt.Errorf("close private key: %w", err)
	}
	signer, err := ssh.NewSignerFromKey(privateKey)
	if err != nil {
		return BootstrapResult{}, fmt.Errorf("create signer: %w", err)
	}
	endpoint := net.JoinHostPort(options.Address, fmt.Sprintf("%d", fingerprint.Port))
	dialer := net.Dialer{Timeout: options.Timeout}
	connection, err := dialer.DialContext(ctx, "tcp", endpoint)
	if err != nil {
		return BootstrapResult{}, fmt.Errorf("dial SSH endpoint: %w", err)
	}
	defer connection.Close()
	if err := connection.SetDeadline(time.Now().Add(options.Timeout)); err != nil {
		return BootstrapResult{}, fmt.Errorf("set SSH handshake deadline: %w", err)
	}
	clientConnection, channels, requests, err := ssh.NewClientConn(connection, endpoint, &ssh.ClientConfig{User: options.User, Auth: []ssh.AuthMethod{ssh.Password(options.Password)}, HostKeyCallback: pinnedHostKey(fingerprint.SHA256), Timeout: options.Timeout})
	if err != nil {
		return BootstrapResult{}, fmt.Errorf("authenticate SSH bootstrap session: %w", err)
	}
	if err := connection.SetDeadline(time.Time{}); err != nil {
		_ = clientConnection.Close()
		return BootstrapResult{}, fmt.Errorf("clear SSH handshake deadline: %w", err)
	}
	client := ssh.NewClient(clientConnection, channels, requests)
	defer client.Close()
	session, err := client.NewSession()
	if err != nil {
		return BootstrapResult{}, fmt.Errorf("open SSH bootstrap session: %w", err)
	}
	defer session.Close()
	publicKey := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(signer.PublicKey())))
	command := "umask 077; mkdir -p ~/.ssh; touch ~/.ssh/authorized_keys; key=" + shellQuote(publicKey) + "; grep -qxF \"$key\" ~/.ssh/authorized_keys || printf '%s\\n' \"$key\" >> ~/.ssh/authorized_keys; chmod 700 ~/.ssh; chmod 600 ~/.ssh/authorized_keys"
	if err := session.Run(command); err != nil {
		return BootstrapResult{}, fmt.Errorf("install SSH public key: %w", err)
	}
	removePrivateKey = false
	return BootstrapResult{Address: options.Address, Port: fingerprint.Port, User: options.User, HostKeySHA256: fingerprint.SHA256, PrivateKey: options.PrivateKeyPath}, nil
}

func shellQuote(value string) string {
	return "'" + strings.ReplaceAll(value, "'", "'\"'\"'") + "'"
}
