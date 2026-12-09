package main

import (
	"fmt"
	"os"
	"runtime/debug"

	"github.com/wxccs/totem/internal/logging"
)

func main() {
	logger := startupLogger()
	const fn = "cmd.totem.main"
	log := logging.WithFn(logger, fn)

	executable, _ := os.Executable()
	cwd, _ := os.Getwd()
	log.Info("starting totem",
		"version", buildVersion, "commit", buildCommit,
		"executable", executable, "cwd", cwd,
	)

	defer func() {
		if recovered := recover(); recovered != nil {
			stack := debug.Stack()
			err := fmt.Errorf("panic: %v", recovered)
			log.Error("panic during startup", "error", err)
			reportFatal(err, stack)
			os.Exit(1)
		}
	}()

	if err := NewRootCmd(logger).Execute(); err != nil {
		log.Error("command failed", "error", err)
		reportFatal(err, nil)
		os.Exit(1)
	}
}
