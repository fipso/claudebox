package main

import (
	"bytes"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

func TestPipeChild(t *testing.T) {
	switch os.Getenv("CLAUDEBOX_PIPE_CHILD") {
	case "copy":
		io.Copy(os.Stdout, os.Stdin)
		os.Stderr.WriteString("diagnostic\n")
		os.Exit(42)
	case "signal":
		signal.Reset(syscall.SIGTERM)
		syscall.Kill(os.Getpid(), syscall.SIGTERM)
		time.Sleep(time.Hour)
	case "ignore-eof":
		io.Copy(io.Discard, os.Stdin)
		time.Sleep(time.Hour)
	}
}

func pipeFixture(t *testing.T, mode string, data []byte) (int, []byte, []byte) {
	t.Helper()
	dir := t.TempDir()
	inPath := filepath.Join(dir, "in")
	if err := os.WriteFile(inPath, data, 0600); err != nil {
		t.Fatal(err)
	}
	input, err := os.Open(inPath)
	if err != nil {
		t.Fatal(err)
	}
	defer input.Close()
	output, err := os.Create(filepath.Join(dir, "out"))
	if err != nil {
		t.Fatal(err)
	}
	defer output.Close()
	stderr, err := os.Create(filepath.Join(dir, "err"))
	if err != nil {
		t.Fatal(err)
	}
	defer stderr.Close()
	cmd := exec.Command(os.Args[0], "-test.run=^TestPipeChild$")
	cmd.Env = append(os.Environ(), "CLAUDEBOX_PIPE_CHILD="+mode)
	code := runPiped(cmd, input, output, stderr, nil)
	out, err := os.ReadFile(output.Name())
	if err != nil {
		t.Fatal(err)
	}
	diagnostic, err := os.ReadFile(stderr.Name())
	if err != nil {
		t.Fatal(err)
	}
	return code, out, diagnostic
}

func TestPipesPreserveBytesAndExitStatus(t *testing.T) {
	data := bytes.Repeat([]byte{0, 255, '\n', '\r', 'a'}, 500000)
	code, out, diagnostic := pipeFixture(t, "copy", data)
	if code != 42 {
		t.Fatalf("exit=%d, want 42", code)
	}
	if !bytes.Equal(data, out) {
		t.Fatalf("output truncated or modified: got %d bytes, want %d", len(out), len(data))
	}
	if string(diagnostic) != "diagnostic\n" {
		t.Fatalf("stderr was mixed or lost: %q", diagnostic)
	}
}

func TestSignaledExitIsNotSuccess(t *testing.T) {
	code, _, _ := pipeFixture(t, "signal", nil)
	if code != 128+int(syscall.SIGTERM) {
		t.Fatalf("exit=%d, want SIGTERM status", code)
	}
}

func TestDisconnectedCommandIsTerminated(t *testing.T) {
	code, _, _ := pipeFixture(t, "ignore-eof", nil)
	if code != 128+int(syscall.SIGTERM) {
		t.Fatalf("disconnected command exit=%d, want SIGTERM status", code)
	}
}
