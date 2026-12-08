package main

import (
	"bytes"
	"errors"
	"log"
	"os"
	"strings"
	"testing"
)

// Scrapes repeat every few seconds. A persistent failure must be logged once,
// a changed reason again, and recovery once, so the journal explains health
// gauges without being flooded by identical messages.
func TestFailureLogReportsOnlyChanges(t *testing.T) {
	var output bytes.Buffer
	log.SetOutput(&output)
	defer log.SetOutput(os.Stderr)
	defer log.SetFlags(log.Flags())
	log.SetFlags(0)

	failures := failureLog{source: "fixture"}
	for _, err := range []error{
		nil,
		errors.New("permission denied"),
		errors.New("permission denied"),
		errors.New("unsupported snapshot header"),
		nil,
		nil,
	} {
		failures.observe(err)
	}

	want := "fixture: collection failed: permission denied\n" +
		"fixture: collection failed: unsupported snapshot header\n" +
		"fixture: collection recovered\n"
	if output.String() != want {
		t.Fatalf("unexpected log:\n%s", output.String())
	}
}

// Kernel-shaped text copied into errors must stay short.
func TestTruncateBoundsText(t *testing.T) {
	if got := truncate(strings.Repeat("x", 100), 8); got != "xxxxxxxx..." {
		t.Fatalf("got %q", got)
	}
	if got := truncate("short", 8); got != "short" {
		t.Fatalf("got %q", got)
	}
}
