package apppath

import (
	"os"
	"path/filepath"
	"testing"
)

func TestOriginalExecutableReturnsTheRunningExecutable(t *testing.T) {
	executable, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	got := OriginalExecutable(executable)
	if got == "" {
		t.Fatal("OriginalExecutable returned an empty path")
	}

	want, err := filepath.EvalSymlinks(executable)
	if err != nil {
		t.Fatalf("EvalSymlinks(%q): %v", executable, err)
	}
	resolved, err := filepath.EvalSymlinks(got)
	if err != nil {
		t.Fatalf("EvalSymlinks(%q): %v", got, err)
	}
	if resolved != want {
		t.Errorf("OriginalExecutable = %q, want %q", resolved, want)
	}
}

func TestOriginalExecutableEmpty(t *testing.T) {
	if got := OriginalExecutable(""); got != "" {
		t.Errorf("OriginalExecutable(\"\") = %q, want empty", got)
	}
}
