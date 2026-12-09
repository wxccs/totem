package main

import (
	"log/slog"
	"os"

	"github.com/wxccs/totem/internal/logging"
)

func main() {
	logger := logging.Init(os.Stderr, slog.LevelInfo)
	const fn = "cmd.totem.main"
	log := logging.WithFn(logger, fn)

	if err := NewRootCmd(logger).Execute(); err != nil {
		log.Error("command failed", "error", err)
		os.Exit(1)
	}
}
