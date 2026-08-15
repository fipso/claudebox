package claudebox

import (
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strings"
	"sync"
	"syscall"

	"github.com/creack/pty"
)

// SandboxedPTY is a single interactive shell running inside a Sandbox.
// Multiple SandboxedPTYs can share one Sandbox — each one is its own
// runsc-exec'd process with its own PTY master.
type SandboxedPTY struct {
	ptmx       *os.File
	cmd        *exec.Cmd
	output     chan []byte
	outputDone chan struct{}
	done       chan struct{}
	sandbox    *Sandbox
	closeOnce  sync.Once
	waitErr    error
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

// NewPTY spawns a fresh login shell inside the already-running sandbox.
func (s *Sandbox) NewPTY(shell string, cols, rows uint16, cellW, cellH int) (*SandboxedPTY, error) {
	if shell == "" {
		shell = DefaultShell()
	}
	return s.NewPTYProcess([]string{shell, "-l"}, "", []string{"SHELL=" + shell}, cols, rows, cellW, cellH)
}

// NewPTYProcess spawns an exact argv inside the already-running sandbox.
// The sandbox outlives the process. An empty cwd uses the user's home directory.
//
// We allocate a host-side PTY pair and hand the slave to `runsc exec` as
// stdin/stdout/stderr. runsc's --console-socket path fails under rootless
// gVisor when terminal=true, so stdio passthrough supplies the TTY.
func (s *Sandbox) NewPTYProcess(argv []string, cwd string, env []string, cols, rows uint16, cellW, cellH int) (*SandboxedPTY, error) {
	if len(argv) == 0 || argv[0] == "" {
		return nil, fmt.Errorf("process argv must include an executable")
	}
	if strings.HasPrefix(argv[0], "-") {
		return nil, fmt.Errorf("invalid executable %q: must not start with '-'", argv[0])
	}
	for _, arg := range argv {
		if strings.ContainsRune(arg, '\x00') {
			return nil, fmt.Errorf("process argv contains a NUL byte")
		}
	}
	for _, entry := range env {
		if strings.ContainsRune(entry, '\x00') || !strings.Contains(entry, "=") {
			return nil, fmt.Errorf("invalid process environment entry")
		}
	}

	u, err := user.Current()
	if err != nil {
		return nil, fmt.Errorf("get current user: %w", err)
	}
	home := u.HomeDir
	if cwd == "" {
		cwd = home
	}
	if !filepath.IsAbs(cwd) || strings.ContainsRune(cwd, '\x00') {
		return nil, fmt.Errorf("process cwd must be an absolute path")
	}
	path := os.Getenv("PATH")
	if path == "" {
		path = "/usr/bin:/bin"
	}

	args := []string{
		"--user=" + s.pastaNetns.UserNsPath,
		"--net=" + s.pastaNetns.NsPath,
		"--preserve-credentials",
		"--",
		"runsc",
		"--root=" + s.stateDir,
		"--rootless",
		"--platform=systrap",
		"--network=host",
		"--ignore-cgroups",
		"exec",
		"--cwd=" + cwd,
		"--env=TERM=xterm-256color",
		"--env=HOME=" + home,
		"--env=PATH=" + path,
		"--env=USER=" + u.Username,
	}
	for _, entry := range env {
		args = append(args, "--env="+entry)
	}
	args = append(args, s.containerID)
	// NOTE: no "--" separator here. runsc stops parsing flags at the
	// container ID, so every following element is exact process argv.
	args = append(args, argv...)
	cmd := exec.Command("nsenter", args...)

	ptmx, err := pty.Start(cmd)
	if err != nil {
		return nil, fmt.Errorf("pty.Start runsc exec: %w", err)
	}

	pty.Setsize(ptmx, &pty.Winsize{
		Rows: rows,
		Cols: cols,
		X:    cols * uint16(cellW),
		Y:    rows * uint16(cellH),
	})

	p := &SandboxedPTY{
		ptmx:       ptmx,
		cmd:        cmd,
		output:     make(chan []byte, 256),
		outputDone: make(chan struct{}),
		done:       make(chan struct{}),
		sandbox:    s,
	}

	go p.readLoop()
	go p.waitLoop()
	return p, nil
}

func (p *SandboxedPTY) readLoop() {
	defer close(p.outputDone)
	defer close(p.output)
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

func (p *SandboxedPTY) waitLoop() {
	p.waitErr = p.cmd.Wait()
	<-p.outputDone
	close(p.done)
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

// Done returns a channel that closes after the process exits and output drains.
func (p *SandboxedPTY) Done() <-chan struct{} {
	return p.done
}

// ExitCode waits for process completion and returns its exit status.
func (p *SandboxedPTY) ExitCode() int {
	<-p.done
	if p.waitErr == nil {
		return 0
	}
	if exitError, ok := p.waitErr.(*exec.ExitError); ok {
		return exitError.ExitCode()
	}
	return 1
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

// Close terminates this shell. The parent sandbox is not affected.
func (p *SandboxedPTY) Close() {
	p.closeOnce.Do(func() {
		if p.cmd != nil && p.cmd.Process != nil {
			_ = p.cmd.Process.Signal(syscall.SIGHUP)
		}
		if p.ptmx != nil {
			_ = p.ptmx.Close()
		}
	})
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
