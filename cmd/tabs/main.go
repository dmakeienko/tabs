// Command tabs serves a homepage of the apps a user can reach.
package main

import (
	"context"
	"errors"
	"flag"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/dmakeienko/tabs/internal/auth"
	"github.com/dmakeienko/tabs/internal/config"
	"github.com/dmakeienko/tabs/internal/discovery"
	"github.com/dmakeienko/tabs/internal/discovery/activedirectory"
	"github.com/dmakeienko/tabs/internal/store"
	"github.com/dmakeienko/tabs/internal/web"
)

const reloadInterval = 3 * time.Second

func main() {
	path := flag.String("config", "config.yaml", "path to config.yaml or config.json")
	flag.Parse()
	slog.SetDefault(slog.New(slog.NewJSONHandler(os.Stdout, nil)))
	if err := run(*path); err != nil {
		slog.Error("tabs stopped", "error", err)
		os.Exit(1)
	}
}

func run(path string) error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	cfg, err := config.Load(path)
	if err != nil {
		return err
	}
	st, err := store.Open(path, cfg)
	if err != nil {
		return err
	}
	a, err := auth.New(cfg)
	if err != nil {
		return err
	}
	engine := discovery.New(st, activedirectory.New)
	go engine.Schedule(ctx)
	go reload(ctx, st)

	srv := &http.Server{
		Handler:           web.New(cfg, st, engine, a),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		IdleTimeout:       2 * time.Minute,
	}
	listener, err := net.Listen("tcp", cfg.Server.Listen)
	if err != nil {
		return err
	}
	slog.Info("listening", "address", cfg.Server.Listen)
	return serve(ctx, srv, listener)
}

// serve runs srv until ctx is done, then waits for the requests in flight.
func serve(ctx context.Context, srv *http.Server, listener net.Listener) error {
	stopped := make(chan error, 1)
	go func() {
		<-ctx.Done()
		shutdown, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		defer cancel()
		stopped <- srv.Shutdown(shutdown)
	}()
	// Serve returns as soon as the shutdown starts, not when it finishes.
	if err := srv.Serve(listener); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return <-stopped
}

func reload(ctx context.Context, st *store.Store) {
	ticker := time.NewTicker(reloadInterval)
	defer ticker.Stop()
	var last string
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		var message string
		if err := st.Reload(); err != nil {
			message = err.Error()
		}
		if message != last && message != "" {
			slog.Error("reload failed, keeping the last good state", "error", message)
		}
		last = message
	}
}
