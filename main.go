package main

import (
	"context"
	"errors"
	"fmt"
	"os"

	"github.com/trawn3333/dinf/internal/config"
	"github.com/trawn3333/dinf/internal/engine"
	"github.com/trawn3333/dinf/internal/render"
	"github.com/trawn3333/dinf/schema"
)

// version is set with -ldflags "-X main.version=...".
var version = "dev"

func main() {
	cfg, err := config.Parse(os.Args[1:], version, os.Stderr)
	if err != nil {
		if errors.Is(err, config.ErrHelp) {
			os.Exit(0)
		}
		var flagErr config.FlagError
		if !errors.As(err, &flagErr) {
			fmt.Fprintln(os.Stderr, "dinf:", err)
		}
		os.Exit(2)
	}
	if cfg.ShowVersion {
		fmt.Println("dinf", version)
		os.Exit(0)
	}
	if cfg.ShowSchema {
		_, _ = os.Stdout.Write(schema.JSON)
		if len(schema.JSON) == 0 || schema.JSON[len(schema.JSON)-1] != '\n' {
			fmt.Println()
		}
		os.Exit(0)
	}
	rep, err := engine.Run(context.Background(), cfg)
	if err != nil {
		fmt.Fprintln(os.Stderr, "dinf:", err)
		os.Exit(2)
	}
	if cfg.JSON {
		if err := render.JSON(os.Stdout, rep); err != nil {
			fmt.Fprintln(os.Stderr, "dinf:", err)
			os.Exit(2)
		}
		return
	}
	color := !cfg.NoColor && os.Getenv("NO_COLOR") == "" && isTerminal(os.Stdout)
	render.Text(os.Stdout, rep, color)
}

func isTerminal(f *os.File) bool {
	fi, err := f.Stat()
	if err != nil {
		return false
	}
	return fi.Mode()&os.ModeCharDevice != 0
}
