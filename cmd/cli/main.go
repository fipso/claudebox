package main

import (
	"flag"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"strings"
	"syscall"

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
	os.Exit(run())
}

func run() int {
	var (
		mounts          stringSlice
		lanRanges       stringSlice
		extraEnv        stringSlice
		noMountHome     bool
		proxyPort       int
		cwd             string
		execMode        bool
		protocolVersion bool
		runtimeCheck    bool
	)

	flag.Var(&mounts, "mount", "extra bind mount in /path:ro or /path:rw format (repeatable)")
	flag.Var(&lanRanges, "lan-range", "CIDR range to allow LAN access to (repeatable)")
	flag.Var(&extraEnv, "env", "process environment entry in KEY=VALUE form (repeatable)")
	flag.BoolVar(&noMountHome, "no-mount-home", false, "do not mount home directory read-write")
	flag.IntVar(&proxyPort, "proxy-port", 0, "port of the MITM proxy to allow through the firewall")
	flag.StringVar(&cwd, "cwd", "", "absolute working directory inside the sandbox")
	flag.BoolVar(&execMode, "exec", false, "execute exact command argv instead of a login shell")
	flag.BoolVar(&protocolVersion, "pum-protocol-version", false, "print the supported PUM launcher protocol and exit")
	flag.BoolVar(&runtimeCheck, "pum-runtime-check", false, "verify required runtime commands and exit")
	flag.Usage = func() {
		fmt.Fprintf(os.Stderr, "Usage: claudebox [flags] [shell]\n       claudebox [flags] --exec -- command [args...]\n\nSpawn a sandboxed PTY using gVisor + pasta.\n\nFlags:\n")
		flag.PrintDefaults()
	}
	flag.Parse()
	if protocolVersion {
		fmt.Println("1")
		return 0
	}
	if runtimeCheck {
		missing := missingRuntimeCommands()
		if len(missing) > 0 {
			fmt.Fprintf(os.Stderr, "missing runtime commands: %s\n", strings.Join(missing, ", "))
			return 1
		}
		fmt.Println("ok")
		return 0
	}

	argv := flag.Args()
	if execMode {
		if len(argv) == 0 {
			fmt.Fprintln(os.Stderr, "--exec requires a command")
			return 2
		}
	} else if len(argv) > 1 {
		fmt.Fprintln(os.Stderr, "login shell mode accepts at most one shell path")
		return 2
	}

	var mountSpecs []claudebox.MountSpec
	for _, mount := range mounts {
		path, mode, err := parseMountFlag(mount)
		if err != nil {
			fmt.Fprintf(os.Stderr, "invalid --mount %q: %v\n", mount, err)
			return 2
		}
		mountSpecs = append(mountSpecs, claudebox.MountSpec{Path: path, Mode: mode})
	}
	for _, entry := range extraEnv {
		if strings.ContainsRune(entry, '\x00') || !strings.Contains(entry, "=") || strings.HasPrefix(entry, "=") {
			fmt.Fprintln(os.Stderr, "--env requires KEY=VALUE")
			return 2
		}
	}

	cols, rows := uint16(80), uint16(24)
	if w, h, err := term.GetSize(int(os.Stdin.Fd())); err == nil {
		cols, rows = uint16(w), uint16(h)
	}

	oldState, err := term.MakeRaw(int(os.Stdin.Fd()))
	if err != nil {
		fmt.Fprintf(os.Stderr, "failed to set raw mode: %v\n", err)
		return 1
	}
	defer term.Restore(int(os.Stdin.Fd()), oldState)

	sb, err := claudebox.NewSandbox(claudebox.SandboxConfig{
		ExtraEnv:       extraEnv,
		AllowedLAN:     lanRanges,
		ProxyAllowPort: proxyPort,
		MountHome:      !noMountHome,
		ExtraMounts:    mountSpecs,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "failed to create sandbox: %v\n", err)
		return 1
	}
	defer sb.Close()

	var spty *claudebox.SandboxedPTY
	if execMode {
		spty, err = sb.NewPTYProcess(argv, cwd, extraEnv, cols, rows, 8, 16)
	} else {
		shell := claudebox.DefaultShell()
		if len(argv) == 1 {
			shell = argv[0]
		}
		if cwd == "" && len(extraEnv) == 0 {
			spty, err = sb.NewPTY(shell, cols, rows, 8, 16)
		} else {
			processEnv := append([]string(nil), extraEnv...)
			processEnv = append(processEnv, "SHELL="+shell)
			spty, err = sb.NewPTYProcess([]string{shell, "-l"}, cwd, processEnv, cols, rows, 8, 16)
		}
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "failed to spawn process: %v\n", err)
		return 1
	}
	defer spty.Close()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGWINCH)
	defer signal.Stop(sigCh)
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

	output := spty.Output()
	for {
		select {
		case data, ok := <-output:
			if !ok {
				return spty.ExitCode()
			}
			_, _ = os.Stdout.Write(data)
		case <-spty.Done():
			return spty.ExitCode()
		}
	}
}

func missingRuntimeCommands() []string {
	var missing []string
	for _, command := range []string{"runsc", "pasta", "iptables", "ip6tables", "ip", "nsenter", "unshare"} {
		if _, err := exec.LookPath(command); err != nil {
			missing = append(missing, command)
		}
	}
	return missing
}

func parseMountFlag(value string) (path, mode string, err error) {
	if value == "" || strings.ContainsRune(value, '\x00') {
		return "", "", fmt.Errorf("path is empty or contains a NUL byte")
	}
	index := strings.LastIndex(value, ":")
	if index < 0 {
		return value, "rw", nil
	}
	suffix := value[index+1:]
	if suffix == "ro" || suffix == "rw" {
		path = value[:index]
		if path == "" {
			return "", "", fmt.Errorf("path is empty")
		}
		return path, suffix, nil
	}
	return value, "rw", nil
}
