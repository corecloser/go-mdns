//go:build linux || darwin || windows

// Package hosttest is what the tests that speak on the host's own
// network share: how each leaves when where it runs is what keeps it
// from running.
package hosttest

import (
	"errors"
	"os"
	"runtime"
	"syscall"
	"testing"
)

// Refused leaves the test when the environment is what refused a
// packet to the group.
func Refused(t *testing.T, err error) {
	t.Helper()

	if errors.Is(err, os.ErrPermission) {
		Unablef(t, "this environment does not let a program send to the group: %v", err)
	}

	// macOS 15 keeps a program it was not told to trust off the local
	// network, and says there is no route: GitHub's runners are such,
	// and nothing in a workflow grants it
	// (https://github.com/actions/runner-images/issues/10924). Skipped
	// under CI too: failing there would fail every run.
	if runtime.GOOS == "darwin" && errors.Is(err, syscall.EHOSTUNREACH) {
		t.Skipf("macOS keeps this program off the local network: %v", err)
	}
}

// Unablef leaves a test that cannot be run where it is; and fails it
// under CI, where a leg that skips has run nothing of its system's code.
func Unablef(t *testing.T, format string, args ...any) {
	t.Helper()

	if os.Getenv("CI") != "" {
		t.Fatalf(format, args...)
	}

	t.Skipf(format, args...)
}
