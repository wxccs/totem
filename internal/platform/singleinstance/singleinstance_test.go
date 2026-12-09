//go:build !windows

package singleinstance

import (
	"os"
	"testing"
	"time"
)

func TestSingleInstanceNotifiesFirst(t *testing.T) {
	dir, err := os.MkdirTemp("", "totem-si")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.RemoveAll(dir) }()

	first, running, err := Acquire(dir)
	if err != nil {
		t.Fatalf("first Acquire: %v", err)
	}
	if running {
		t.Fatal("first Acquire reported an existing instance")
	}

	second, running, err := Acquire(dir)
	if err != nil {
		t.Fatalf("second Acquire: %v", err)
	}
	if !running || second != nil {
		t.Fatal("second Acquire did not report the first instance")
	}

	select {
	case <-first.ShowRequests():
	case <-time.After(2 * time.Second):
		t.Fatal("first instance received no show request")
	}

	if err := first.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	third, running, err := Acquire(dir)
	if err != nil {
		t.Fatalf("third Acquire: %v", err)
	}
	if running {
		t.Fatal("lock survived Close")
	}
	_ = third.Close()

	if _, err := os.Stat(dir + "/totem.sock"); !os.IsNotExist(err) {
		t.Error("socket file was not cleaned up")
	}
}
