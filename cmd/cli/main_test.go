package main

import "testing"

func TestMissingRuntimeCommands(t *testing.T) {
	t.Setenv("PATH", "")
	missing := missingRuntimeCommands()
	if len(missing) != 7 {
		t.Fatalf("missingRuntimeCommands() = %v; want all runtime commands", missing)
	}
}

func TestParseMountFlag(t *testing.T) {
	tests := []struct {
		input string
		path  string
		mode  string
	}{
		{input: "/work", path: "/work", mode: "rw"},
		{input: "/work:ro", path: "/work", mode: "ro"},
		{input: "/work:rw", path: "/work", mode: "rw"},
		{input: "/work:name", path: "/work:name", mode: "rw"},
	}
	for _, test := range tests {
		path, mode, err := parseMountFlag(test.input)
		if err != nil {
			t.Fatalf("parseMountFlag(%q): %v", test.input, err)
		}
		if path != test.path || mode != test.mode {
			t.Fatalf("parseMountFlag(%q) = %q, %q; want %q, %q", test.input, path, mode, test.path, test.mode)
		}
	}
}

func TestParseMountFlagRejectsEmptyPath(t *testing.T) {
	for _, input := range []string{"", ":ro", ":rw", "bad\x00path"} {
		if _, _, err := parseMountFlag(input); err == nil {
			t.Fatalf("parseMountFlag(%q) succeeded", input)
		}
	}
}
