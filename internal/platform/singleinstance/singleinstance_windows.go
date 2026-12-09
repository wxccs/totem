//go:build windows

package singleinstance

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// listen opens a loopback listener and records its port for later launches.
func listen(dir string) (net.Listener, error) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	address, ok := listener.Addr().(*net.TCPAddr)
	if !ok {
		_ = listener.Close()
		return nil, fmt.Errorf("singleinstance: unexpected listener address %s", listener.Addr())
	}
	if err := os.WriteFile(portPath(dir), []byte(strconv.Itoa(address.Port)), 0o600); err != nil {
		_ = listener.Close()
		return nil, err
	}
	return listener, nil
}

// notify asks the running instance to show its window.
func notify(dir string) error {
	data, err := os.ReadFile(portPath(dir))
	if err != nil {
		return err
	}
	port := strings.TrimSpace(string(data))
	conn, err := net.DialTimeout("tcp", "127.0.0.1:"+port, 2*time.Second)
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close() }()
	_, err = conn.Write([]byte("show"))
	return err
}

// cleanup removes the port file.
func cleanup(dir string) {
	_ = os.Remove(portPath(dir))
}

// portPath returns the port file path for a configuration directory.
func portPath(dir string) string {
	return filepath.Join(dir, "totem.port")
}
