package claudebox

import (
	"path/filepath"
	"testing"
)

func TestRelativePathInside(t *testing.T) {
	base := filepath.Join(string(filepath.Separator), "home", "user")
	tests := []struct {
		name   string
		target string
		inside bool
	}{
		{name: "same", target: base, inside: true},
		{name: "child", target: filepath.Join(base, "code", "app"), inside: true},
		{name: "parent", target: filepath.Dir(base), inside: false},
		{name: "sibling", target: filepath.Join(filepath.Dir(base), "other"), inside: false},
		{name: "outside", target: filepath.Join(string(filepath.Separator), "tmp", "work"), inside: false},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			_, inside := relativePathInside(base, test.target)
			if inside != test.inside {
				t.Fatalf("relativePathInside(%q, %q) inside = %v; want %v", base, test.target, inside, test.inside)
			}
		})
	}
}
