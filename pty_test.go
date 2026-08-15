package claudebox

import (
	"strings"
	"testing"
)

func TestNewPTYProcessRejectsInvalidInputBeforeSpawn(t *testing.T) {
	sandbox := &Sandbox{}
	tests := []struct {
		name string
		argv []string
		cwd  string
		env  []string
		want string
	}{
		{name: "empty argv", want: "executable"},
		{name: "empty executable", argv: []string{""}, want: "executable"},
		{name: "leading dash", argv: []string{"--bad"}, want: "must not start"},
		{name: "nul argument", argv: []string{"/bin/sh", "bad\x00arg"}, want: "NUL"},
		{name: "relative cwd", argv: []string{"/bin/sh"}, cwd: "work", want: "absolute"},
		{name: "invalid env", argv: []string{"/bin/sh"}, env: []string{"BROKEN"}, want: "environment"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			_, err := sandbox.NewPTYProcess(test.argv, test.cwd, test.env, 80, 24, 8, 16)
			if err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("error = %v; want substring %q", err, test.want)
			}
		})
	}
}
