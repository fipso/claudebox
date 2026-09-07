package claudebox

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

// MountSpec describes an extra bind mount for the sandbox.
type MountSpec struct {
	Path string
	Mode string // "ro" or "rw"
}

// SandboxConfig describes everything needed to create a sandbox.
// The shell is chosen per-PTY via Sandbox.NewPTY, not here — the sandbox
// itself runs a long-lived init process so it can host many shells.
type SandboxConfig struct {
	// Context controls startup and lifetime; nil uses context.Background().
	Context        context.Context `json:"-"`
	ExtraEnv       []string
	AllowedLAN     []string
	ProxyAllowPort int
	MountHome      bool
	ExtraMounts    []MountSpec
}

// Sandbox is a running gVisor container with a pasta netns, ready to host
// one or more interactive shells spawned via NewPTY.
type Sandbox struct {
	bundleDir   string
	stateDir    string
	containerID string
	initCmd     *exec.Cmd
	initPtmx    *os.File // init's PTY master; kept open but never read
	pastaNetns  *PastaNetns
	createdAt   time.Time
	config      SandboxConfig
}

// Init args for the container's init process. We want something that never
// exits on its own so the container outlives individual shells. /bin/sh is
// always present on Linux; the loop guards against `sleep` being missing.
var sandboxInitArgs = []string{"/bin/sh", "-c", "while :; do sleep 3600; done"}

// sandboxCapabilities is the capability set granted to processes inside the
// sandbox: enough for uid-0 file operations (package installs, chown) but no
// mount, ptrace, or network-admin powers. Notably absent is CAP_SYS_ADMIN,
// which among other things gates TIOCSTI injection across shells sharing one
// sandbox.
var sandboxCapabilities = []string{
	"CAP_CHOWN",
	"CAP_DAC_OVERRIDE",
	"CAP_FOWNER",
	"CAP_SETGID",
	"CAP_SETPCAP",
	"CAP_SETUID",
}

// sandboxResolvConf is bind-mounted over /etc/resolv.conf. Public recursive
// resolvers only — never 127.0.0.53/systemd-resolved, which LAN blocking kills.
const sandboxResolvConf = `# claudebox — public DNS (host loopback stubs are unreachable)
nameserver 1.1.1.1
nameserver 1.0.0.1
nameserver 8.8.8.8
options edns0
`

// NewSandbox creates an OCI bundle, starts a pasta netns, and boots a gVisor
// container with a long-running init process. Returns a Sandbox ready to
// host shells via NewPTY.
func NewSandbox(cfg SandboxConfig) (*Sandbox, error) {
	ctx := cfg.Context
	if ctx == nil {
		ctx = context.Background()
	}
	bundleDir, err := os.MkdirTemp("", "claudebox-bundle-")
	if err != nil {
		return nil, fmt.Errorf("create bundle dir: %w", err)
	}

	stateDir, err := os.MkdirTemp("", "claudebox-state-")
	if err != nil {
		os.RemoveAll(bundleDir)
		return nil, fmt.Errorf("create state dir: %w", err)
	}

	cleanupDirs := func() {
		os.RemoveAll(bundleDir)
		os.RemoveAll(stateDir)
	}

	// Make a private, mutable copy of env so we can rewrite proxy vars without
	// leaking changes back to the caller.
	extraEnv := append([]string(nil), cfg.ExtraEnv...)

	proxyAllowPort := cfg.ProxyAllowPort
	if proxyAllowPort == 0 {
		proxyAllowPort = detectProxyPort(extraEnv)
	}

	pastaNetns, err := StartPasta(ctx, proxyAllowPort, cfg.AllowedLAN)
	if err != nil {
		cleanupDirs()
		return nil, fmt.Errorf("start pasta: %w", err)
	}

	if pastaNetns.GatewayIP != "" {
		rewriteLocalhostProxyEnv(extraEnv, pastaNetns.GatewayIP)
	}

	if err := GenerateBundle(bundleDir, sandboxInitArgs, extraEnv, cfg.MountHome, cfg.ExtraMounts); err != nil {
		pastaNetns.Stop()
		cleanupDirs()
		return nil, fmt.Errorf("generate bundle: %w", err)
	}

	containerID := filepath.Base(bundleDir)

	// Init still uses terminal=true + console socket — simplest way to
	// keep runsc run happy. We receive the master fd and park it.
	sockPath := filepath.Join(bundleDir, "console.sock")
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: sockPath, Net: "unix"})
	if err != nil {
		pastaNetns.Stop()
		cleanupDirs()
		return nil, fmt.Errorf("listen console socket: %w", err)
	}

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
		conn.SetReadDeadline(time.Now().Add(10 * time.Second))
		f, err := recvFd(conn)
		consoleCh <- consoleResult{file: f, err: err}
	}()

	cmd := exec.CommandContext(ctx, "nsenter",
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
		cleanupDirs()
		return nil, fmt.Errorf("start runsc: %w", err)
	}

	var result consoleResult
	select {
	case <-ctx.Done():
		listener.Close()
		cmd.Process.Kill()
		cmd.Wait()
		console := <-consoleCh
		if console.file != nil {
			console.file.Close()
		}
		pastaNetns.Stop()
		cleanupDirs()
		return nil, ctx.Err()
	case result = <-consoleCh:
	case <-time.After(10 * time.Second):
		listener.Close()
		cmd.Process.Kill()
		cmd.Wait()
		console := <-consoleCh
		if console.file != nil {
			console.file.Close()
		}
		pastaNetns.Stop()
		cleanupDirs()
		return nil, fmt.Errorf("timeout waiting for console socket from runsc\nstderr: %s", runscStderr.String())
	}
	if result.err != nil {
		cmd.Process.Kill()
		cmd.Wait()
		pastaNetns.Stop()
		cleanupDirs()
		return nil, fmt.Errorf("receive console fd: %w", result.err)
	}

	// `runsc run` sends the console fd during setup, but the container state may
	// not be loadable yet. Without this wait an immediate NewPTY (runsc exec)
	// races the sandbox and fails with "loading sandbox: file does not exist".
	if err := waitContainerReady(ctx, pastaNetns, stateDir, containerID, 10*time.Second); err != nil {
		cmd.Process.Kill()
		cmd.Wait()
		result.file.Close()
		pastaNetns.Stop()
		cleanupDirs()
		return nil, fmt.Errorf("wait for container ready: %w\nstderr: %s", err, runscStderr.String())
	}

	s := &Sandbox{
		bundleDir:   bundleDir,
		stateDir:    stateDir,
		containerID: containerID,
		initCmd:     cmd,
		initPtmx:    result.file,
		pastaNetns:  pastaNetns,
		createdAt:   time.Now(),
		config:      cfg,
	}
	return s, nil
}

// waitContainerReady polls `runsc state` (inside the sandbox's namespaces) until
// the container reports created/running, so callers can safely exec into it.
func waitContainerReady(ctx context.Context, ns *PastaNetns, stateDir, containerID string, timeout time.Duration) error {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	var lastOut []byte
	var lastErr error
	for {
		out, err := exec.CommandContext(ctx, "nsenter",
			"--user="+ns.UserNsPath,
			"--net="+ns.NsPath,
			"--preserve-credentials",
			"--",
			"runsc",
			"--root="+stateDir,
			"--rootless",
			"state",
			containerID,
		).CombinedOutput()
		lastOut, lastErr = out, err
		if err == nil && (bytes.Contains(out, []byte(`"running"`)) || bytes.Contains(out, []byte(`"created"`))) {
			return nil
		}
		if ctx.Err() != nil {
			return fmt.Errorf("timeout after %s (last err: %v, state: %s)", timeout, lastErr, strings.TrimSpace(string(lastOut)))
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// ID returns the container ID (the bundle directory basename).
func (s *Sandbox) ID() string { return s.containerID }

// CreatedAt returns the time the sandbox was created.
func (s *Sandbox) CreatedAt() time.Time { return s.createdAt }

// Config returns the configuration the sandbox was created with.
func (s *Sandbox) Config() SandboxConfig { return s.config }

// Close terminates the sandbox, kills any remaining shells, and cleans up
// all resources. Safe to call once. The init process reap is bounded: if
// the nsenter+runsc pair takes longer than 5s to exit after SIGHUP, it is
// SIGKILL'd rather than hanging the caller.
func (s *Sandbox) Close() {
	if s.initCmd != nil && s.initCmd.Process != nil {
		s.initCmd.Process.Signal(syscall.SIGHUP)
	}
	if s.initPtmx != nil {
		s.initPtmx.Close()
	}

	if s.initCmd != nil {
		waitCh := make(chan struct{})
		go func() {
			s.initCmd.Wait()
			close(waitCh)
		}()
		select {
		case <-waitCh:
		case <-time.After(5 * time.Second):
			s.initCmd.Process.Kill()
			select {
			case <-waitCh:
			case <-time.After(2 * time.Second):
			}
		}
	}
	if s.containerID != "" {
		for _, args := range [][]string{
			{"--root=" + s.stateDir, "kill", s.containerID, "KILL"},
			{"--root=" + s.stateDir, "delete", "--force", s.containerID},
		} {
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			exec.CommandContext(ctx, "runsc", args...).Run()
			cancel()
		}
	}
	if s.bundleDir != "" {
		os.RemoveAll(s.bundleDir)
	}
	if s.stateDir != "" {
		os.RemoveAll(s.stateDir)
	}
	if s.pastaNetns != nil {
		s.pastaNetns.Stop()
	}
}

// GenerateBundle creates an OCI bundle directory with config.json for runsc.
// The rootfs is an empty directory — host / is bind-mounted read-only via the spec.
// initArgs becomes process.args — the long-lived init for the container.
func GenerateBundle(dir string, initArgs []string, extraEnv []string, mountHome bool, extraMounts []MountSpec) error {
	rootfs := filepath.Join(dir, "rootfs")
	if err := os.MkdirAll(rootfs, 0755); err != nil {
		return fmt.Errorf("create rootfs dir: %w", err)
	}

	u, err := user.Current()
	if err != nil {
		return fmt.Errorf("get current user: %w", err)
	}
	home := u.HomeDir
	path := os.Getenv("PATH")
	if path == "" {
		path = "/usr/bin:/bin"
	}

	// On NixOS, fish/bash source /nix/store/...-set-environment which completely
	// replaces PATH based on uid (root inside sandbox). Since we already pass
	// the correct host PATH, skip that by setting __NIXOS_SET_ENVIRONMENT_DONE=1.
	if _, err := os.Stat("/etc/fish/nixos-env-preinit.fish"); err == nil {
		extraEnv = append(extraEnv, "__NIXOS_SET_ENVIRONMENT_DONE=1")
	}

	mounts := []map[string]any{
		{
			"destination": "/",
			"source":      "/",
			"type":        "bind",
			"options":     []string{"rbind", "ro"},
		},
		{
			"destination": "/proc",
			"source":      "proc",
			"type":        "proc",
		},
		{
			"destination": "/tmp",
			"source":      "tmpfs",
			"type":        "tmpfs",
		},
		{
			"destination": "/dev",
			"source":      "tmpfs",
			"type":        "tmpfs",
		},
		{
			"destination": "/dev/pts",
			"source":      "devpts",
			"type":        "devpts",
		},
	}

	// Host /etc/resolv.conf often points at a loopback stub (systemd-resolved
	// 127.0.0.53, NetworkManager, etc.). LAN blocking rejects 127.0.0.0/8, so
	// DNS breaks while raw-IP HTTPS still works. Always inject public resolvers.
	resolvPath := filepath.Join(rootfs, "resolv.conf")
	if err := os.WriteFile(resolvPath, []byte(sandboxResolvConf), 0644); err != nil {
		return fmt.Errorf("write resolv.conf: %w", err)
	}
	mounts = append(mounts, map[string]any{
		"destination": "/etc/resolv.conf",
		"source":      resolvPath,
		"type":        "bind",
		"options":     []string{"rbind", "ro"},
	})

	if mountHome {
		mounts = append(mounts, map[string]any{
			"destination": home,
			"source":      home,
			"type":        "bind",
			"options":     []string{"rbind", "rw"},
		})
	} else {
		// Bind-mount an empty dir over home to mask it from the read-only root.
		// We use a real directory (not tmpfs) so sub-mount destinations can be
		// created inside it by the runtime.
		emptyHome := filepath.Join(rootfs, "empty-home")
		os.MkdirAll(emptyHome, 0755)

		// Pre-create mount points inside the empty home so runsc can mount over them.
		for _, m := range extraMounts {
			if rel, err := filepath.Rel(home, m.Path); err == nil && !filepath.IsAbs(rel) {
				dest := filepath.Join(emptyHome, rel)
				source := m.Path
				if resolved, err := filepath.EvalSymlinks(source); err == nil {
					source = resolved
				}
				if info, err := os.Stat(source); err == nil && !info.IsDir() {
					os.MkdirAll(filepath.Dir(dest), 0755)
					os.WriteFile(dest, nil, 0644)
				} else {
					os.MkdirAll(dest, 0755)
				}
			}
		}
		mounts = append(mounts, map[string]any{
			"destination": home,
			"source":      emptyHome,
			"type":        "bind",
			"options":     []string{"rbind", "rw"},
		})
	}

	for _, m := range extraMounts {
		opts := []string{"rbind", "ro"}
		if m.Mode == "rw" {
			opts = []string{"rbind", "rw"}
		}
		source := m.Path
		if resolved, err := filepath.EvalSymlinks(source); err == nil {
			source = resolved
		}
		mounts = append(mounts, map[string]any{
			"destination": m.Path,
			"source":      source,
			"type":        "bind",
			"options":     opts,
		})
	}

	spec := map[string]any{
		"ociVersion": "1.0.0",
		"process": map[string]any{
			"terminal": true,
			"user": map[string]any{
				"uid": 0,
				"gid": 0,
			},
			"noNewPrivileges": true,
			"capabilities": map[string]any{
				"bounding":  sandboxCapabilities,
				"effective": sandboxCapabilities,
				"permitted": sandboxCapabilities,
			},
			"args": initArgs,
			"env": append([]string{
				"TERM=xterm-256color",
				"HOME=" + home,
				"PATH=" + path,
				"USER=" + u.Username,
			}, extraEnv...),
			"cwd": home,
		},
		"root": map[string]any{
			"path":     "rootfs",
			"readonly": false,
		},
		"mounts": mounts,
		"linux": map[string]any{
			"namespaces": []map[string]any{
				{"type": "pid"},
				{"type": "mount"},
				{"type": "uts"},
				{"type": "ipc"},
			},
		},
	}

	data, err := json.MarshalIndent(spec, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal OCI spec: %w", err)
	}

	configPath := filepath.Join(dir, "config.json")
	if err := os.WriteFile(configPath, data, 0644); err != nil {
		return fmt.Errorf("write config.json: %w", err)
	}

	return nil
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
