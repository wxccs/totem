// Package singleinstance keeps one totem process per configuration
// directory and lets a second launch ask the first one to show its window.
package singleinstance

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/gofrs/flock"
)

// Instance is the process holding the instance lock.
type Instance struct {
	dir      string
	lock     *flock.Flock
	listener net.Listener
	shows    chan struct{}
	once     sync.Once
}

// Acquire takes the instance lock. When another process holds it, Acquire
// sends a show request to that process and reports running=true with a nil
// Instance.
func Acquire(dir string) (*Instance, bool, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, false, fmt.Errorf("singleinstance: creating %s: %w", dir, err)
	}

	lock := flock.New(filepath.Join(dir, "totem.lock"))
	locked, err := lock.TryLock()
	if err != nil {
		return nil, false, fmt.Errorf("singleinstance: taking lock: %w", err)
	}
	if !locked {
		if err := notify(dir); err != nil {
			return nil, true, fmt.Errorf("singleinstance: notifying running instance: %w", err)
		}
		return nil, true, nil
	}

	listener, err := listen(dir)
	if err != nil {
		_ = lock.Unlock()
		return nil, false, fmt.Errorf("singleinstance: listening: %w", err)
	}

	instance := &Instance{
		dir:      dir,
		lock:     lock,
		listener: listener,
		shows:    make(chan struct{}, 1),
	}
	go instance.accept()
	return instance, false, nil
}

// ShowRequests receives one value per show request from a later launch.
func (i *Instance) ShowRequests() <-chan struct{} {
	return i.shows
}

// accept handles incoming show requests.
func (i *Instance) accept() {
	for {
		conn, err := i.listener.Accept()
		if err != nil {
			return
		}
		_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		buffer := make([]byte, 64)
		count, _ := conn.Read(buffer)
		_ = conn.Close()
		if strings.TrimSpace(string(buffer[:count])) != "show" {
			continue
		}
		select {
		case i.shows <- struct{}{}:
		default:
		}
	}
}

// Close releases the listener, the socket and the lock.
func (i *Instance) Close() error {
	var err error
	i.once.Do(func() {
		err = i.listener.Close()
		cleanup(i.dir)
		_ = i.lock.Unlock()
	})
	return err
}
