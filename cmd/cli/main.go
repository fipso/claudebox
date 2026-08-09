package main

import (
	"flag"
	"fmt"
	"os"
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
	var (
		mounts      stringSlice
		lanRanges   stringSlice
		noMountHome bool
		proxyPort   int
	)

	flag.Var(&mounts, "mount", "extra bind mount in /path:ro or /path:rw format (repeatable)")
	flag.Var(&lanRanges, "lan-range", "CIDR range to allow LAN access to (repeatable)")
	flag.BoolVar(&noMountHome, "no-mount-home", false, "do not mount home directory read-write")
	flag.IntVar(&proxyPort, "proxy-port", 0, "port of the MITM proxy to allow through the firewall")
	flag.Usage = func() {
		fmt.Fprintf(os.Stderr, "Usage: claudebox [flags] [shell]\n\nSpawn a sandboxed shell using gVisor + pasta.\n\nFlags:\n")
		flag.PrintDefaults()
	}
	flag.Parse()

	shell := flag.Arg(0)
	if shell == "" {
		shell = claudebox.DefaultShell()
	}

	var mountSpecs []claudebox.MountSpec
	for _, m := range mounts {
		path, mode := parseMountFlag(m)
		mountSpecs = append(mountSpecs, claudebox.MountSpec{Path: path, Mode: mode})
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

	for {
		select {
		case data := <-spty.Output():
			os.Stdout.Write(data)
		case <-spty.Done():
			return
		}
	}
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
