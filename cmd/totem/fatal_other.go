//go:build !windows

package main

// notifyFatal leaves fatal errors to the terminal and the log file on
// platforms with a visible console.
func notifyFatal(string, string) {}
