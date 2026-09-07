package claudebox

import (
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"os/user"
	"strings"
	"syscall"

	"github.com/creack/pty"
)

// SandboxedPTY is a single interactive shell running inside a Sandbox.
// Multiple SandboxedPTYs can share one Sandbox — each one is its own
// runsc-exec'd process with its own PTY master.
type SandboxedPTY struct {
	ptmx    *os.File
	cmd     *exec.Cmd
	output  chan []byte
	done    chan struct{}
	sandbox *Sandbox
	readErr error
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

// NewPTY spawns a fresh shell inside the already-running sandbox and returns
// a SandboxedPTY connected to it. The sandbox outlives the shell.
//
// Implementation note: we allocate a host-side PTY pair and hand the slave to
// `runsc exec` as stdin/stdout/stderr. runsc's --console-socket path fails
// under gVisor rootless ("not a typewriter") when terminal=true is set in the
// process spec, so we bypass that and let stdio passthrough give the shell a
// TTY the normal way.
func (s *Sandbox) NewPTY(shell string, cols, rows uint16, cellW, cellH int) (*SandboxedPTY, error) {
	if shell == "" {
		shell = DefaultShell()
	}
	if strings.HasPrefix(shell, "-") {
		// runsc's flag parser stops at the container ID, so a leading '-'
		// can't inject flags — but it would fail deep inside runsc with an
		// opaque "executable not found". Reject it here for a clear error.
		return nil, fmt.Errorf("invalid shell %q: must not start with '-'", shell)
	}

	u, err := user.Current()
	if err != nil {
		return nil, fmt.Errorf("get current user: %w", err)
	}
	home := u.HomeDir
	path := os.Getenv("PATH")
	if path == "" {
		path = "/usr/bin:/bin"
	}

	cmd := exec.Command("nsenter",
		"--user="+s.pastaNetns.UserNsPath,
		"--net="+s.pastaNetns.NsPath,
		"--preserve-credentials",
		"--",
		"runsc",
		"--root="+s.stateDir,
		"--rootless",
		"--platform=systrap",
		"--network=host",
		"--ignore-cgroups",
		"exec",
		"--cwd="+home,
		"--env=TERM=xterm-256color",
		"--env=HOME="+home,
		"--env=PATH="+path,
		"--env=USER="+u.Username,
		"--env=SHELL="+shell,
		s.containerID,
		// NOTE: no "--" separator here. runsc's flag parsing (gVisor's fork
		// of Go's flag package) stops at the first positional — the container
		// ID — so everything after it is verbatim command argv. A literal
		// "--" would be executed as the command itself.
		shell, "-l",
	)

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
		ptmx:    ptmx,
		cmd:     cmd,
		output:  make(chan []byte, 256),
		done:    make(chan struct{}),
		sandbox: s,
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
			// EOF and EIO are how a PTY reports "the last slave fd is gone",
			// i.e. the shell exited — the normal end of a session. Anything
			// else ends the sandbox just as abruptly but for a reason worth
			// naming: the caller cannot tell the two apart, and the teardown
			// that follows (Sandbox.Close) kills the container and removes the
			// bundle and state dirs, so an unrecorded error leaves nothing at
			// all to diagnose afterwards.
			if err != io.EOF && !isEIO(err) {
				p.readErr = err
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

// ReadError returns the error that ended the read loop, or nil when the shell
// simply exited (EOF/EIO). Only meaningful once Done() has fired: readLoop
// assigns it before its deferred close(done), so a receive on Done()
// happens-after the write and no further synchronization is needed.
func (p *SandboxedPTY) ReadError() error {
	return p.readErr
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
	if p.cmd != nil && p.cmd.Process != nil {
		p.cmd.Process.Signal(syscall.SIGHUP)
	}
	if p.ptmx != nil {
		p.ptmx.Close()
	}
	go func() {
		if p.cmd != nil {
			p.cmd.Wait()
		}
	}()
}

// Command returns an unstarted *exec.Cmd that runs the given command
// inside the sandbox via runsc exec with separate stdin/stdout/stderr
// (no PTY, no terminal munging). The caller owns starting the Cmd,
// wiring its Stdout/Stderr/Stdin, and calling Wait.
//
// The returned Cmd is preconfigured with nsenter+runsc exec flags,
// TERM=dumb, and the sandbox's HOME/PATH/USER env vars. The working
// directory inside the sandbox is set to wd.
func (s *Sandbox) Command(wd, command string, args ...string) *exec.Cmd {
	home := os.Getenv("HOME")
	path := os.Getenv("PATH")
	if path == "" {
		path = "/usr/bin:/bin"
	}
	uname := os.Getenv("USER")

	cmd := exec.Command("nsenter",
		"--user="+s.pastaNetns.UserNsPath,
		"--net="+s.pastaNetns.NsPath,
		"--preserve-credentials",
		"--",
		"runsc",
		"--root="+s.stateDir,
		"--rootless",
		"--platform=systrap",
		"--network=host",
		"--ignore-cgroups",
		"exec",
		"--cwd="+wd,
		"--env=TERM=dumb",
		"--env=HOME="+home,
		"--env=PATH="+path,
		"--env=USER="+uname,
		s.containerID,
		// NOTE: no "--" separator — runsc's flag parser stops at the
		// container ID, so everything after it is verbatim command argv.
		// A literal "--" would be executed as the command itself.
		command,
	)
	cmd.Args = append(cmd.Args, args...)
	return cmd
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
