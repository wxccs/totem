package main

import (
	"bytes"
	"io"
	"log/slog"
	"strings"
	"testing"
)

func discardLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

func TestRootVersionFlag(t *testing.T) {
	root := NewRootCmd(discardLogger())
	out := &bytes.Buffer{}
	root.SetOut(out)
	root.SetArgs([]string{"-v"})

	if err := root.Execute(); err != nil {
		t.Fatalf("executing -v: %v", err)
	}

	got := out.String()
	for _, label := range []string{
		"totem ",
		"Go version: ",
		"Build environment: ",
		"Git commit: ",
		"Build time: ",
	} {
		if !strings.Contains(got, label) {
			t.Errorf("version output %q does not contain %q", got, label)
		}
	}
}

func TestRootGlobalFlags(t *testing.T) {
	root := NewRootCmd(discardLogger())
	for _, name := range []string{"config", "minimize"} {
		if root.PersistentFlags().Lookup(name) == nil {
			t.Errorf("persistent flag %q is not registered", name)
		}
	}
}

func TestImportCommandIsPlaceholder(t *testing.T) {
	root := NewRootCmd(discardLogger())
	root.SetOut(io.Discard)
	root.SetErr(io.Discard)
	root.SetArgs([]string{"import", "winauth.xml"})

	err := root.Execute()
	if err == nil {
		t.Fatal("expected an error from the import placeholder")
	}
	if !strings.Contains(err.Error(), "not implemented") {
		t.Errorf("unexpected error: %v", err)
	}
}
