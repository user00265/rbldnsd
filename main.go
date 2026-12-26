// Copyright (c) 2024 Elisamuel Resto Donate <sam@samresto.dev>
// SPDX-License-Identifier: MIT

package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"github.com/user00265/rbldnsd/internal/config"
	"github.com/user00265/rbldnsd/internal/server"
)

var errNoConfig = errors.New("no configuration file or zone specifications provided")

// multiLevelHandler routes ERROR logs to stderr and lower levels to stdout.
type multiLevelHandler struct {
	infoHandler  slog.Handler
	errorHandler slog.Handler
}

func (h *multiLevelHandler) Enabled(ctx context.Context, level slog.Level) bool {
	return h.infoHandler.Enabled(ctx, level) || h.errorHandler.Enabled(ctx, level)
}

func (h *multiLevelHandler) Handle(ctx context.Context, r slog.Record) error {
	if r.Level >= slog.LevelError {
		return h.errorHandler.Handle(ctx, r)
	}
	return h.infoHandler.Handle(ctx, r)
}

func (h *multiLevelHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	return &multiLevelHandler{
		infoHandler:  h.infoHandler.WithAttrs(attrs),
		errorHandler: h.errorHandler.WithAttrs(attrs),
	}
}

func (h *multiLevelHandler) WithGroup(name string) slog.Handler {
	return &multiLevelHandler{
		infoHandler:  h.infoHandler.WithGroup(name),
		errorHandler: h.errorHandler.WithGroup(name),
	}
}

var (
	Version = "1.0.0"
	GitHash = ""
	Branch  = ""
)

func versionString() string {
	switch {
	case Version != "":
		if GitHash != "" {
			return "v" + Version + "+" + GitHash
		}
		return "v" + Version
	case Branch == "master" && GitHash != "":
		return "next (" + GitHash + ")"
	case GitHash != "":
		return GitHash
	default:
		return "dev"
	}
}

func parseZoneSpecs(raw string) ([]config.ZoneConfig, error) {
	specs := strings.Fields(raw)
	if len(specs) == 0 {
		return nil, fmt.Errorf("invalid zone specification %q: expected zone:type:file[,file...]", raw)
	}

	zones := make([]config.ZoneConfig, 0, len(specs))
	for _, spec := range specs {
		parts := strings.SplitN(spec, ":", 3)
		if len(parts) != 3 || parts[0] == "" || parts[1] == "" || parts[2] == "" {
			return nil, fmt.Errorf("invalid zone specification %q: expected zone:type:file[,file...]", spec)
		}

		files := strings.Split(parts[2], ",")
		for _, f := range files {
			if f == "" {
				return nil, fmt.Errorf("invalid zone specification %q: empty file entry", spec)
			}
		}

		zones = append(zones, config.ZoneConfig{
			Name:  parts[0],
			Type:  parts[1],
			Files: files,
		})
	}

	return zones, nil
}

func resolveConfig(configFlag, bindFlag, zonesFlag string) (*config.Config, string, error) {
	cfgPath := configFlag
	if cfgPath == "" && zonesFlag == "" {
		cfgPath = os.Getenv("CONFIG_PATH")
	}

	var cfg *config.Config
	if cfgPath != "" {
		loaded, err := config.LoadConfig(cfgPath)
		if err != nil {
			return nil, "", err
		}
		cfg = loaded
	} else {
		if zonesFlag == "" {
			return nil, "", errNoConfig
		}

		zones, err := parseZoneSpecs(zonesFlag)
		if err != nil {
			return nil, "", err
		}

		bindAddr := "0.0.0.0:53"
		if bindFlag != "" {
			bindAddr = bindFlag
		}

		cfg = &config.Config{
			Server: config.ServerConfig{
				Bind:    bindAddr,
				Timeout: 5,
			},
			Zones: zones,
			Logging: config.LoggingConfig{
				Level: "info",
			},
		}
	}

	if envLevel := os.Getenv("LOG_LEVEL"); envLevel != "" {
		cfg.Logging.Level = envLevel
	} else if cfg.Logging.Level == "" {
		cfg.Logging.Level = "info"
	}

	return cfg, cfgPath, nil
}

func parseLogLevel(level string) slog.Level {
	switch strings.ToLower(level) {
	case "debug":
		return slog.LevelDebug
	case "warn", "warning":
		return slog.LevelWarn
	case "error":
		return slog.LevelError
	default:
		return slog.LevelInfo
	}
}

func main() {
	handler := &multiLevelHandler{
		infoHandler:  slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}),
		errorHandler: slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelError}),
	}
	slog.SetDefault(slog.New(handler))

	var (
		bind       = flag.String("b", "", "bind address and port (host:port)")
		zones      = flag.String("z", "", "zone specifications (zone:type:file,...)")
		configFile = flag.String("c", "", "config file (YAML)")
		version    = flag.Bool("v", false, "show version")
	)
	flag.Bool("n", false, "run in foreground (default, kept for compatibility)")
	flag.Parse()

	if *version {
		fmt.Println("rbldnsd " + versionString())
		fmt.Println("GitHub: https://github.com/user00265/rbldnsd")
		os.Exit(0)
	}

	slog.Info("rbldnsd starting", "version", versionString())

	cfg, cfgPath, err := resolveConfig(*configFile, *bind, *zones)
	if err != nil {
		if errors.Is(err, errNoConfig) {
			fmt.Fprintln(os.Stderr, "usage: rbldnsd [options]")
			fmt.Fprintln(os.Stderr, "  -b address:port  bind address and port (default: 0.0.0.0:53)")
			fmt.Fprintln(os.Stderr, "  -z specs         zone specifications (zone:type:file,...)")
			fmt.Fprintln(os.Stderr, "  -c config.yaml   config file (YAML)")
			fmt.Fprintln(os.Stderr, "  -n               run in foreground (default, kept for compatibility)")
			fmt.Fprintln(os.Stderr, "  -v               show version")
			os.Exit(1)
		}
		slog.Error("failed to load config", "error", err)
		os.Exit(1)
	}

	logLevel := parseLogLevel(cfg.Logging.Level)
	handler = &multiLevelHandler{
		infoHandler:  slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{Level: logLevel}),
		errorHandler: slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelError}),
	}
	slog.SetDefault(slog.New(handler))

	srv := &server.Server{
		Config:     cfg,
		ConfigPath: cfgPath,
	}
	if initErr := srv.Init(context.Background()); initErr != nil {
		slog.Error("failed to initialize server", "error", initErr)
		os.Exit(1)
	}

	sigChan := make(chan os.Signal, 1)
	signal.Notify(sigChan, syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP)

	go func() {
		for sig := range sigChan {
			switch sig {
			case syscall.SIGHUP:
				slog.Info("received SIGHUP, reloading zones")
				if reloadErr := srv.Reload(); reloadErr != nil {
					slog.Error("failed to reload zones", "error", reloadErr)
				}
			case syscall.SIGINT, syscall.SIGTERM:
				srv.Shutdown()
				return
			}
		}
	}()

	serveErr := srv.ListenAndServe()
	signal.Stop(sigChan)
	if serveErr != nil {
		slog.Error("server error", "error", serveErr)
		os.Exit(1)
	}
}
