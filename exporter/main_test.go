package main

import (
	"os"
	"path/filepath"
	"testing"
)

// writeFixture creates a small stand-in for one procfs or sysfs file. Tests use
// temporary roots so they never depend on, or modify, the running host's state.
func writeFixture(t *testing.T, path, contents string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(contents), 0600); err != nil {
		t.Fatal(err)
	}
}
