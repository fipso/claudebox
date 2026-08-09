package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"sync"
	"syscall"
	"time"

	"claudebox"

	"golang.org/x/crypto/ssh"
)

type server struct {
	token        string
	defaultShell string
	registry     *registry

	hostKey    ssh.Signer
	authKeys   map[string]bool
	authKeysMu sync.RWMutex

	// map sandbox id → shell chosen at spawn time, so SSH sessions default
	// to what the HTTP caller asked for. Mutex because spawn and session
	// lookups happen concurrently.
	shells struct {
		sync.RWMutex
		m map[string]string
	}
}

func main() {
	var (
		httpAddr    string
		sshAddr     string
		dataDir     string
		token       string
		authKeyPath string
	)

	flag.StringVar(&httpAddr, "http", "127.0.0.1:8080", "HTTP API listen address")
	flag.StringVar(&sshAddr, "ssh", "127.0.0.1:2222", "SSH server listen address")
	flag.StringVar(&dataDir, "data-dir", defaultDataDir(), "directory for host key and default authorized_keys")
	flag.StringVar(&token, "token", "", "HTTP API bearer token (defaults to $CLAUDEBOX_TOKEN; if empty one is generated)")
	flag.StringVar(&authKeyPath, "authorized-keys", "", "path to SSH authorized_keys (default: <data-dir>/authorized_keys)")
	flag.Parse()

	if err := os.MkdirAll(dataDir, 0700); err != nil {
		log.Fatalf("create data dir: %v", err)
	}
	if authKeyPath == "" {
		authKeyPath = filepath.Join(dataDir, "authorized_keys")
	}

	if token == "" {
		token = os.Getenv("CLAUDEBOX_TOKEN")
	}
	if token == "" {
		var buf [16]byte
		rand.Read(buf[:])
		token = hex.EncodeToString(buf[:])
		log.Printf("generated bearer token: %s", token)
	}

	hostKey, err := loadOrCreateHostKey(filepath.Join(dataDir, "ssh_host_ed25519_key"))
	if err != nil {
		log.Fatalf("load host key: %v", err)
	}

	authKeys, err := loadAuthorizedKeys(authKeyPath)
	if err != nil {
		log.Fatalf("load authorized_keys: %v", err)
	}
	if len(authKeys) == 0 {
		log.Printf("warning: no keys in %s — all SSH connections will be refused", authKeyPath)
	}

	s := &server{
		token:        token,
		defaultShell: claudebox.DefaultShell(),
		registry:     newRegistry(),
		hostKey:      hostKey,
		authKeys:     authKeys,
	}
	s.shells.m = map[string]string{}

	sshListener, err := net.Listen("tcp", sshAddr)
	if err != nil {
		log.Fatalf("ssh listen %s: %v", sshAddr, err)
	}
	log.Printf("ssh listening on %s", sshAddr)

	httpListener, err := net.Listen("tcp", httpAddr)
	if err != nil {
		log.Fatalf("http listen %s: %v", httpAddr, err)
	}
	log.Printf("http listening on %s", httpAddr)
	log.Printf("ssh host key fingerprint: %s", ssh.FingerprintSHA256(hostKey.PublicKey()))

	httpSrv := &http.Server{
		Handler:      s.httpHandler(),
		ReadTimeout:  30 * time.Second,
		WriteTimeout: 30 * time.Second,
	}

	go func() {
		if err := s.serveSSH(sshListener); err != nil && !errors.Is(err, net.ErrClosed) {
			log.Printf("ssh serve: %v", err)
		}
	}()

	go func() {
		if err := httpSrv.Serve(httpListener); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Printf("http serve: %v", err)
		}
	}()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	<-sigCh
	log.Printf("shutting down…")

	sshListener.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	httpSrv.Shutdown(ctx)

	s.registry.shutdown()
	log.Printf("bye")
}

func defaultDataDir() string {
	if d := os.Getenv("XDG_DATA_HOME"); d != "" {
		return filepath.Join(d, "claudebox")
	}
	if home, err := os.UserHomeDir(); err == nil {
		return filepath.Join(home, ".local", "share", "claudebox")
	}
	return "./claudebox-data"
}

// Guard against unused import when the value of fmt is only referenced via
// format strings in other files of this package.
var _ = fmt.Sprintf
