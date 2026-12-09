//go:build !windows

package singleinstance

import (
	"net"
	"os"
	"path/filepath"
	"time"
)

// listen opens the local socket used for show requests.
func listen(dir string) (net.Listener, error) {
	path := socketPath(dir)
	_ = os.Remove(path)
	return net.Listen("unix", path)
}

// notify asks the running instance to show its window.
func notify(dir string) error {
	conn, err := net.DialTimeout("unix", socketPath(dir), 2*time.Second)
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close() }()
	_, err = conn.Write([]byte("show"))
	return err
}

// cleanup removes the socket file after the listener closes.
func cleanup(dir string) {
	_ = os.Remove(socketPath(dir))
}

// socketPath returns the socket path for a configuration directory.
func socketPath(dir string) string {
	return filepath.Join(dir, socketFileName)
}

const socketFileName = "totem.sock"
