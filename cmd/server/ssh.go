package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"encoding/pem"
	"fmt"
	"log"
	"net"
	"os"

	"claudebox"

	"golang.org/x/crypto/ssh"
)

// loadOrCreateHostKey reads an ed25519 PEM host key from path, or generates a
// new one and persists it. Returns the parsed ssh.Signer.
func loadOrCreateHostKey(path string) (ssh.Signer, error) {
	if data, err := os.ReadFile(path); err == nil {
		s, err := ssh.ParsePrivateKey(data)
		if err != nil {
			return nil, fmt.Errorf("parse host key %s: %w", path, err)
		}
		return s, nil
	}

	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate ed25519: %w", err)
	}
	pemBytes, err := ssh.MarshalPrivateKey(priv, "claudebox-host")
	if err != nil {
		return nil, fmt.Errorf("marshal private key: %w", err)
	}
	data := pem.EncodeToMemory(pemBytes)
	if err := os.WriteFile(path, data, 0600); err != nil {
		return nil, fmt.Errorf("write host key %s: %w", path, err)
	}
	return ssh.ParsePrivateKey(data)
}

// loadAuthorizedKeys parses an OpenSSH authorized_keys file into a set of
// fingerprints. Missing file is not an error — returns an empty set.
func loadAuthorizedKeys(path string) (map[string]bool, error) {
	out := map[string]bool{}
	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return out, nil
	}
	if err != nil {
		return nil, err
	}
	for len(data) > 0 {
		key, _, _, rest, err := ssh.ParseAuthorizedKey(data)
		if err != nil {
			break
		}
		out[ssh.FingerprintSHA256(key)] = true
		data = rest
	}
	return out, nil
}

func (s *server) serveSSH(listener net.Listener) error {
	cfg := &ssh.ServerConfig{
		PublicKeyCallback: func(conn ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			s.authKeysMu.RLock()
			allowed := s.authKeys[ssh.FingerprintSHA256(key)]
			s.authKeysMu.RUnlock()
			if !allowed {
				return nil, fmt.Errorf("public key not authorized")
			}
			if s.registry.get(conn.User()) == nil {
				return nil, fmt.Errorf("no sandbox with id %q", conn.User())
			}
			return &ssh.Permissions{Extensions: map[string]string{"sandbox-id": conn.User()}}, nil
		},
	}
	cfg.AddHostKey(s.hostKey)

	for {
		conn, err := listener.Accept()
		if err != nil {
			return err
		}
		go s.handleSSHConn(conn, cfg)
	}
}

func (s *server) handleSSHConn(nConn net.Conn, cfg *ssh.ServerConfig) {
	defer nConn.Close()
	sConn, chans, reqs, err := ssh.NewServerConn(nConn, cfg)
	if err != nil {
		log.Printf("ssh handshake: %v", err)
		return
	}
	defer sConn.Close()
	go ssh.DiscardRequests(reqs)

	sandboxID := sConn.Permissions.Extensions["sandbox-id"]
	e := s.registry.get(sandboxID)
	if e == nil {
		log.Printf("ssh: sandbox %q vanished between auth and session", sandboxID)
		return
	}

	for nc := range chans {
		if nc.ChannelType() != "session" {
			nc.Reject(ssh.UnknownChannelType, "unknown channel type")
			continue
		}
		ch, chReqs, err := nc.Accept()
		if err != nil {
			log.Printf("accept channel: %v", err)
			continue
		}
		go s.handleSession(ch, chReqs, e.sandbox)
	}
}

type ptyReq struct {
	Term     string
	Cols     uint32
	Rows     uint32
	WidthPx  uint32
	HeightPx uint32
	Modes    string
}

type winchReq struct {
	Cols     uint32
	Rows     uint32
	WidthPx  uint32
	HeightPx uint32
}

func (s *server) handleSession(ch ssh.Channel, reqs <-chan *ssh.Request, sb *claudebox.Sandbox) {
	defer ch.Close()

	var cols, rows uint16 = 80, 24

	// Collect pty-req (if any) and wait for shell/exec to actually start a PTY.
	var pty *claudebox.SandboxedPTY
	for req := range reqs {
		switch req.Type {
		case "pty-req":
			var p ptyReq
			if err := ssh.Unmarshal(req.Payload, &p); err == nil {
				cols, rows = uint16(p.Cols), uint16(p.Rows)
			}
			req.Reply(true, nil)

		case "window-change":
			var wr winchReq
			if err := ssh.Unmarshal(req.Payload, &wr); err == nil {
				cols, rows = uint16(wr.Cols), uint16(wr.Rows)
				if pty != nil {
					pty.Resize(cols, rows, 8, 16)
				}
			}
			req.Reply(true, nil)

		case "shell":
			if pty != nil {
				req.Reply(false, nil)
				continue
			}
			p, err := sb.NewPTY(s.defaultShell, cols, rows, 8, 16)
			if err != nil {
				log.Printf("ssh: NewPTY: %v", err)
				req.Reply(false, nil)
				ch.Write([]byte("failed to start shell: " + err.Error() + "\r\n"))
				return
			}
			pty = p
			req.Reply(true, nil)

			go func() {
				for data := range pty.Output() {
					ch.Write(data)
				}
			}()
			go func() {
				buf := make([]byte, 4096)
				for {
					n, err := ch.Read(buf)
					if n > 0 {
						pty.Write(buf[:n])
					}
					if err != nil {
						return
					}
				}
			}()
			go func() {
				<-pty.Done()
				sendExitStatus(ch, uint32(pty.ExitCode()))
				ch.Close()
			}()

		case "exec":
			req.Reply(false, nil)
			ch.Write([]byte("exec not supported; use interactive shell\r\n"))
			return

		default:
			req.Reply(false, nil)
		}
	}

	if pty != nil {
		pty.Close()
	}
}

func sendExitStatus(ch ssh.Channel, status uint32) {
	payload := make([]byte, 4)
	binary.BigEndian.PutUint32(payload, status)
	ch.SendRequest("exit-status", false, payload)
}
