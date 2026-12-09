package main

import (
	"fmt"
	"log/slog"
	"os"
	"runtime/debug"

	"github.com/wxccs/totem/internal/logging"
)

func main() {
	logger := logging.Init(os.Stderr, slog.LevelInfo)
	const fn = "cmd.totem.main"
	log := logging.WithFn(logger, fn)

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
