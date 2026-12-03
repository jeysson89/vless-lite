package main

import (
	"os"
	"strings"
	"testing"
)

// TestVersionConsistent guards against the release version drifting between
// the binary and the files that name the packages. The current version must
// appear in every one of them; older versions in changelog text are fine.
func TestVersionConsistent(t *testing.T) {
	files := []string{
		"install.sh",
		"packaging/build-ipk.py",
		"packaging/build-apk.sh",
		"README.md",
	}
	for _, name := range files {
		b, err := os.ReadFile(name)
		if err != nil {
			t.Fatalf("read %s: %v", name, err)
		}
		if !strings.Contains(string(b), version) {
			t.Errorf("%s does not mention version %s", name, version)
		}
	}
}
