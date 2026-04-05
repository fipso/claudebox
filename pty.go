package claudebox

import (
	"bytes"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"net/url"
	"os/user"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/creack/pty"
)

// SandboxedPTY represents a PTY running inside a gVisor sandbox.
type SandboxedPTY struct {
	ptmx        *os.File
	cmd         *exec.Cmd
	output      chan []byte
	done        chan struct{}
	bundleDir   string
	stateDir    string
	containerID string
	PastaNetns  *PastaNetns
}

// DefaultShell returns the user's default shell.
func DefaultShell() string {
	if s := os.Getenv("SHELL"); s != "" {
		return s
	}
	if u, err := user.Lookup(os.Getenv("USER")); err == nil && u.HomeDir != "" {
		out, err := exec.Command("getent", "passwd", u.Username).Output()
		if err == nil {
			parts := strings.Split(strings.TrimSpace(string(out)), ":")
			if len(parts) >= 7 && parts[6] != "" {
				return parts[6]
			}
		}
	}
	return "/bin/sh"
}

// SpawnSandboxedPTY creates a sandboxed terminal inside a gVisor container
// with pasta network isolation. Returns a SandboxedPTY that can be used to
// read/write to the terminal.
func SpawnSandboxedPTY(shell string, cols, rows uint16, cellW, cellH int, extraEnv []string, allowedLANRanges []string, proxyAllowPort int, mountHome bool, extraMounts []MountSpec) (*SandboxedPTY, error) {
	if shell == "" {
		shell = DefaultShell()
	}

	// Create temp dirs for bundle and state
	bundleDir, err := os.MkdirTemp("", "claudebox-bundle-")
	if err != nil {
		return nil, fmt.Errorf("create bundle dir: %w", err)
	}

	stateDir, err := os.MkdirTemp("", "claudebox-state-")
	if err != nil {
		os.RemoveAll(bundleDir)
		return nil, fmt.Errorf("create state dir: %w", err)
	}

	cleanup := func() {
		os.RemoveAll(bundleDir)
		os.RemoveAll(stateDir)
	}

	// If no explicit proxy port given, try to detect one from HTTPS_PROXY/HTTP_PROXY env vars.
	if proxyAllowPort == 0 {
		proxyAllowPort = detectProxyPort(extraEnv)
	}

	pastaNetns, err := StartPasta(proxyAllowPort, allowedLANRanges)
	if err != nil {
		cleanup()
		return nil, fmt.Errorf("start pasta: %w", err)
	}

	// Rewrite any *_PROXY env vars pointing to 127.0.0.1 to use the pasta gateway IP,
	// since localhost inside the namespace doesn't map to the host.
	if pastaNetns.GatewayIP != "" {
		rewriteLocalhostProxyEnv(extraEnv, pastaNetns.GatewayIP)
	}

	// Generate OCI bundle (after pasta so env vars have the correct proxy host)
	if err := GenerateBundle(bundleDir, shell, extraEnv, mountHome, extraMounts); err != nil {
		pastaNetns.Stop()
		cleanup()
		return nil, fmt.Errorf("generate bundle: %w", err)
	}

	containerID := filepath.Base(bundleDir)

	// Set up console socket — runsc sends the PTY master FD over this
	sockPath := filepath.Join(bundleDir, "console.sock")
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: sockPath, Net: "unix"})
	if err != nil {
		pastaNetns.Stop()
		cleanup()
		return nil, fmt.Errorf("listen console socket: %w", err)
	}

	// Channel to receive the PTY master from the console socket
	type consoleResult struct {
		file *os.File
		err  error
	}
	consoleCh := make(chan consoleResult, 1)
	go func() {
		defer listener.Close()
		conn, err := listener.AcceptUnix()
		if err != nil {
			consoleCh <- consoleResult{err: fmt.Errorf("accept: %w", err)}
			return
		}
		defer conn.Close()
		f, err := recvFd(conn)
		consoleCh <- consoleResult{file: f, err: err}
	}()

	// Run runsc inside pasta's network namespace via nsenter
	cmd := exec.Command("nsenter",
		"--user="+pastaNetns.UserNsPath,
		"--net="+pastaNetns.NsPath,
		"--preserve-credentials",
		"--",
		"runsc",
		"--root="+stateDir,
		"--rootless",
		"--platform=systrap",
		"--network=host",
		"--ignore-cgroups",
		"run",
		"--bundle="+bundleDir,
		"--console-socket="+sockPath,
		containerID,
	)
	var runscStderr bytes.Buffer
	cmd.Stderr = &runscStderr

	if err := cmd.Start(); err != nil {
		listener.Close()
		pastaNetns.Stop()
		cleanup()
		return nil, fmt.Errorf("start runsc: %w", err)
	}

	// Wait for console PTY master from runsc (with timeout)
	var result consoleResult
	select {
	case result = <-consoleCh:
	case <-time.After(10 * time.Second):
		cmd.Process.Kill()
		cmd.Wait()
		pastaNetns.Stop()
		cleanup()
		return nil, fmt.Errorf("timeout waiting for console socket from runsc\nstderr: %s", runscStderr.String())
	}
	if result.err != nil {
		cmd.Process.Kill()
		cmd.Wait()
		pastaNetns.Stop()
		cleanup()
		return nil, fmt.Errorf("receive console fd: %w", result.err)
	}

	ptmx := result.file

	// Set initial terminal size
	pty.Setsize(ptmx, &pty.Winsize{
		Rows: rows,
		Cols: cols,
		X:    cols * uint16(cellW),
		Y:    rows * uint16(cellH),
	})

	p := &SandboxedPTY{
		ptmx:        ptmx,
		cmd:         cmd,
		output:      make(chan []byte, 256),
		done:        make(chan struct{}),
		bundleDir:   bundleDir,
		stateDir:    stateDir,
		containerID: containerID,
		PastaNetns:  pastaNetns,
	}

	go p.readLoop()
	return p, nil
}

func (p *SandboxedPTY) readLoop() {
	defer close(p.done)
	buf := make([]byte, 4096)
	for {
		n, err := p.ptmx.Read(buf)
		if n > 0 {
			data := make([]byte, n)
			copy(data, buf[:n])
			p.output <- data
		}
		if err != nil {
			if err == io.EOF || isEIO(err) {
				return
			}
			return
		}
	}
}

func isEIO(err error) bool {
	if pe, ok := err.(*os.PathError); ok {
		return pe.Err == syscall.EIO
	}
	return false
}

// Output returns a channel that receives terminal output data.
func (p *SandboxedPTY) Output() <-chan []byte {
	return p.output
}

// Done returns a channel that is closed when the PTY process exits.
func (p *SandboxedPTY) Done() <-chan struct{} {
	return p.done
}

// Write sends data to the terminal.
func (p *SandboxedPTY) Write(data []byte) {
	_, _ = p.ptmx.Write(data)
}

// Resize changes the terminal size.
func (p *SandboxedPTY) Resize(cols, rows uint16, cellW, cellH int) {
	pty.Setsize(p.ptmx, &pty.Winsize{
		Rows: rows,
		Cols: cols,
		X:    cols * uint16(cellW),
		Y:    rows * uint16(cellH),
	})
}

// Fd returns the file descriptor of the PTY master.
func (p *SandboxedPTY) Fd() int {
	return int(p.ptmx.Fd())
}

// Close terminates the sandboxed process and cleans up all resources.
func (p *SandboxedPTY) Close() {
	if p.cmd.Process != nil {
		p.cmd.Process.Signal(syscall.SIGHUP)
	}
	p.ptmx.Close()

	go func() {
		p.cmd.Wait()
		if p.containerID != "" {
			exec.Command("runsc", "--root="+p.stateDir, "kill", p.containerID, "KILL").Run()
			exec.Command("runsc", "--root="+p.stateDir, "delete", p.containerID).Run()
		}
		if p.bundleDir != "" {
			os.RemoveAll(p.bundleDir)
		}
		if p.stateDir != "" {
			os.RemoveAll(p.stateDir)
		}
		if p.PastaNetns != nil {
			p.PastaNetns.Stop()
		}
	}()
}

// detectProxyPort extracts the port from HTTPS_PROXY or HTTP_PROXY env vars.
func detectProxyPort(env []string) int {
	for _, e := range env {
		for _, prefix := range []string{"HTTPS_PROXY=", "HTTP_PROXY="} {
			if strings.HasPrefix(e, prefix) {
				if u, err := url.Parse(strings.TrimPrefix(e, prefix)); err == nil {
					if p := u.Port(); p != "" {
						var port int
						fmt.Sscanf(p, "%d", &port)
						if port > 0 {
							return port
						}
					}
				}
			}
		}
	}
	return 0
}

// rewriteLocalhostProxyEnv rewrites HTTPS_PROXY and HTTP_PROXY env vars that
// point to 127.0.0.1 to use gatewayIP instead, since localhost inside a
// network namespace doesn't reach the host.
func rewriteLocalhostProxyEnv(env []string, gatewayIP string) {
	for i, e := range env {
		for _, prefix := range []string{"HTTPS_PROXY=", "HTTP_PROXY="} {
			if strings.HasPrefix(e, prefix) {
				val := strings.TrimPrefix(e, prefix)
				if u, err := url.Parse(val); err == nil && (u.Hostname() == "127.0.0.1" || u.Hostname() == "localhost") {
					u.Host = gatewayIP + ":" + u.Port()
					env[i] = prefix + u.String()
				}
			}
		}
	}
}

// recvFd receives a file descriptor over a Unix socket via SCM_RIGHTS.
func recvFd(conn *net.UnixConn) (*os.File, error) {
	buf := make([]byte, 1)
	oob := make([]byte, syscall.CmsgSpace(4))
	_, oobn, _, _, err := conn.ReadMsgUnix(buf, oob)
	if err != nil {
		return nil, fmt.Errorf("ReadMsgUnix: %w", err)
	}
	msgs, err := syscall.ParseSocketControlMessage(oob[:oobn])
	if err != nil {
		return nil, fmt.Errorf("ParseSocketControlMessage: %w", err)
	}
	for _, msg := range msgs {
		fds, err := syscall.ParseUnixRights(&msg)
		if err != nil {
			continue
		}
		if len(fds) > 0 {
			return os.NewFile(uintptr(fds[0]), "console"), nil
		}
	}
	return nil, fmt.Errorf("no fd received")
}
