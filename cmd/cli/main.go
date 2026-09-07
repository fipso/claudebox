package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"claudebox"

	"golang.org/x/term"
)

type stringSlice []string

func (s *stringSlice) String() string { return strings.Join(*s, ",") }
func (s *stringSlice) Set(v string) error {
	*s = append(*s, v)
	return nil
}

func main() {
	var (
		mounts      stringSlice
		lanRanges   stringSlice
		noMountHome bool
		proxyPort   int
		stdioMode   bool
		cwd         string
	)

	flag.Var(&mounts, "mount", "extra bind mount in /path:ro or /path:rw format (repeatable)")
	flag.Var(&lanRanges, "lan-range", "CIDR range to allow LAN access to (repeatable)")
	flag.BoolVar(&noMountHome, "no-mount-home", false, "do not mount home directory read-write")
	flag.IntVar(&proxyPort, "proxy-port", 0, "port of the MITM proxy to allow through the firewall")
	flag.BoolVar(&stdioMode, "stdio", false, "run command with raw pipes (no PTY); requires --cwd")
	flag.StringVar(&cwd, "cwd", "", "working directory inside sandbox (required with --stdio)")
	flag.Usage = func() {
		f := os.Stderr
		fmt.Fprintf(f, "Usage:\n")
		fmt.Fprintf(f, "  claudebox [flags] [shell]                           interactive sandboxed shell\n")
		fmt.Fprintf(f, "  claudebox [flags] --stdio --cwd <dir> -- <cmd> [...]  run command in sandbox\n\n")
		fmt.Fprintf(f, "Flags:\n")
		flag.PrintDefaults()
	}
	flag.Parse()

	// Build shared mount specs from parsed flags.
	var mountSpecs []claudebox.MountSpec
	for _, m := range mounts {
		path, mode := parseMountFlag(m)
		mountSpecs = append(mountSpecs, claudebox.MountSpec{Path: path, Mode: mode})
	}

	if stdioMode {
		os.Exit(runStdio(cwd, flag.Args(), mountSpecs, lanRanges, proxyPort, noMountHome))
		return
	}

	// --- Interactive (PTY) mode ---
	shell := flag.Arg(0)
	if shell == "" {
		shell = claudebox.DefaultShell()
	}

	cols, rows := uint16(80), uint16(24)
	if w, h, err := term.GetSize(int(os.Stdin.Fd())); err == nil {
		cols, rows = uint16(w), uint16(h)
	}

	oldState, err := term.MakeRaw(int(os.Stdin.Fd()))
	if err != nil {
		fmt.Fprintf(os.Stderr, "failed to set raw mode: %v\n", err)
		os.Exit(1)
	}
	defer term.Restore(int(os.Stdin.Fd()), oldState)

	sb, err := claudebox.NewSandbox(claudebox.SandboxConfig{
		AllowedLAN:     lanRanges,
		ProxyAllowPort: proxyPort,
		MountHome:      !noMountHome,
		ExtraMounts:    mountSpecs,
	})
	if err != nil {
		term.Restore(int(os.Stdin.Fd()), oldState)
		fmt.Fprintf(os.Stderr, "failed to create sandbox: %v\n", err)
		os.Exit(1)
	}
	defer sb.Close()

	spty, err := sb.NewPTY(shell, cols, rows, 8, 16)
	if err != nil {
		term.Restore(int(os.Stdin.Fd()), oldState)
		fmt.Fprintf(os.Stderr, "failed to spawn shell: %v\n", err)
		os.Exit(1)
	}
	defer spty.Close()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGWINCH)
	go func() {
		for range sigCh {
			if w, h, err := term.GetSize(int(os.Stdin.Fd())); err == nil {
				spty.Resize(uint16(w), uint16(h), 8, 16)
			}
		}
	}()

	go func() {
		buf := make([]byte, 1024)
		for {
			n, err := os.Stdin.Read(buf)
			if n > 0 {
				spty.Write(buf[:n])
			}
			if err != nil {
				return
			}
		}
	}()

	// Done() only reports that the read loop stopped — whatever it already
	// pulled off the PTY is still sitting in the output channel (up to its
	// buffer, ~1MB). Selecting on both means a ready Done() can win over ready
	// data and drop the tail of the session, which is exactly the output that
	// explains an abrupt exit. Drain to empty before leaving: readLoop has
	// returned by the time done closes, so there are no senders left and the
	// channel cannot refill.
	var readErr error
copy:
	for {
		select {
		case data := <-spty.Output():
			os.Stdout.Write(data)
		case <-spty.Done():
			for {
				select {
				case data := <-spty.Output():
					os.Stdout.Write(data)
				default:
					readErr = spty.ReadError()
					break copy
				}
			}
		}
	}

	// A PTY that ends on EOF/EIO is just the shell exiting. Anything else took
	// the whole sandbox down with it, and the deferred Close() is about to
	// delete the bundle and state dirs — so say what happened while there is
	// still something to say. Restore the terminal first so the line is
	// readable; the deferred Restore repeating this is harmless.
	if readErr != nil {
		term.Restore(int(os.Stdin.Fd()), oldState)
		fmt.Fprintf(os.Stderr, "claudebox: PTY read failed, tearing down sandbox: %v\n", readErr)
	}
}

// runStdio captures termination during setup as well as command execution.
func runStdio(wd string, args []string, mountSpecs []claudebox.MountSpec, lanRanges []string, proxyPort int, noMountHome bool) int {
	if len(args) == 0 || args[0] == "" || strings.HasPrefix(args[0], "-") {
		fmt.Fprintln(os.Stderr, "claudebox: --stdio requires a command after --")
		return 2
	}
	if !filepath.IsAbs(wd) {
		fmt.Fprintln(os.Stderr, "claudebox: --stdio requires an absolute --cwd")
		return 2
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	signals := make(chan os.Signal, 1)
	signal.Notify(signals, syscall.SIGTERM, syscall.SIGINT, syscall.SIGHUP)
	defer signal.Stop(signals)
	started := make(chan struct{})
	finished := make(chan struct{})
	defer close(finished)
	stopping := make(chan os.Signal, 1)
	go func() {
		select {
		case sig := <-signals:
			stopping <- sig
			select {
			case <-started:
			default:
				cancel()
			}
		case <-finished:
		}
	}()
	sb, err := claudebox.NewSandbox(claudebox.SandboxConfig{
		Context: ctx, MountHome: !noMountHome, ExtraMounts: mountSpecs,
		AllowedLAN: lanRanges, ProxyAllowPort: proxyPort,
	})
	if err != nil {
		select {
		case sig := <-stopping:
			return signalExitCode(sig)
		default:
		}
		fmt.Fprintf(os.Stderr, "claudebox: failed to create sandbox: %v\n", err)
		return 1
	}
	defer sb.Close()
	close(started)
	select {
	case sig := <-stopping:
		return signalExitCode(sig)
	default:
	}
	return runPiped(sb.Command(wd, args[0], args[1:]...), os.Stdin, os.Stdout, os.Stderr, stopping)
}

// Direct output FDs let Wait reap the child without racing an output-copy
// goroutine. Only input needs a pump, so disconnects can trigger bounded teardown.
func runPiped(cmd *exec.Cmd, input, output, stderr *os.File, signals <-chan os.Signal) int {
	stdinR, stdinW, err := os.Pipe()
	if err != nil {
		fmt.Fprintf(stderr, "claudebox: stdin pipe: %v\n", err)
		return 1
	}
	defer stdinR.Close()
	defer stdinW.Close()
	defer input.Close()
	cmd.Stdin, cmd.Stdout, cmd.Stderr = stdinR, output, stderr
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := cmd.Start(); err != nil {
		fmt.Fprintf(stderr, "claudebox: start command: %v\n", err)
		return 1
	}
	stdinR.Close()
	inputDone := make(chan struct{})
	go func() {
		io.Copy(stdinW, input)
		stdinW.Close()
		close(inputDone)
	}()
	done := make(chan int, 1)
	go func() {
		err := cmd.Wait()
		if cmd.ProcessState != nil {
			if status, ok := cmd.ProcessState.Sys().(syscall.WaitStatus); ok && status.Signaled() {
				done <- 128 + int(status.Signal())
				return
			}
			done <- cmd.ProcessState.ExitCode()
		} else {
			fmt.Fprintf(stderr, "claudebox: wait: %v\n", err)
			done <- 1
		}
	}()
	timer := time.NewTimer(time.Hour)
	timer.Stop()
	defer timer.Stop()
	var deadline <-chan time.Time
	stage := 0 // EOF grace, TERM grace, KILL grace
	for {
		select {
		case code := <-done:
			return code
		case <-inputDone:
			inputDone = nil
			if deadline == nil {
				timer.Reset(5 * time.Second)
				deadline = timer.C
			}
		case sig := <-signals:
			syscall.Kill(-cmd.Process.Pid, sig.(syscall.Signal))
			stage = 1
			timer.Reset(3 * time.Second)
			deadline = timer.C
		case <-deadline:
			switch stage {
			case 0:
				syscall.Kill(-cmd.Process.Pid, syscall.SIGTERM)
				stage = 1
				timer.Reset(3 * time.Second)
			case 1:
				syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
				stage = 2
				timer.Reset(2 * time.Second)
			default:
				return 128 + int(syscall.SIGKILL)
			}
		}
	}
}

func signalExitCode(sig os.Signal) int {
	if sig, ok := sig.(syscall.Signal); ok {
		return 128 + int(sig)
	}
	return 1
}

func parseMountFlag(s string) (path, mode string) {
	i := strings.LastIndex(s, ":")
	if i < 0 {
		return s, "rw"
	}
	suffix := s[i+1:]
	if suffix == "ro" || suffix == "rw" {
		return s[:i], suffix
	}
	return s, "rw"
}
