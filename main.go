// authproxy is a localhost reverse proxy in front of the Kubernetes API server.
// It uses a highly-privileged kubeconfig to talk upstream, but enforces a
// downscoping policy (verb/resource deny list) on every incoming request, so
// a less-trusted client (e.g. a local AI agent) can be pointed at it and
// restricted from destructive operations.
//
// Usage:
//
//	authproxy --kubeconfig ~/.kube/config --config policy.yaml
//
// Then point the client at http://127.0.0.1:8443 (no TLS, no auth — bind is loopback-only).
package main

import (
	"context"
	"errors"
	"flag"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"
)

func main() {
	var (
		kubeconfig = flag.String("kubeconfig", os.Getenv("KUBECONFIG"), "path to upstream kubeconfig (defaults to $KUBECONFIG)")
		configPath = flag.String("config", "policy.yaml", "path to proxy policy YAML")
		listenOver = flag.String("listen", "", "override listen address from config (e.g. 127.0.0.1:8443)")
	)
	flag.Parse()

	if *kubeconfig == "" {
		log.Fatal("--kubeconfig is required (or set $KUBECONFIG)")
	}

	cfg, err := LoadConfig(*configPath)
	if err != nil {
		log.Fatalf("config: %v", err)
	}
	if *listenOver != "" {
		cfg.Listen = *listenOver
	}

	handler, upstream, err := NewProxy(*kubeconfig, cfg)
	if err != nil {
		log.Fatalf("proxy: %v", err)
	}

	srv := &http.Server{
		Addr:              cfg.Listen,
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
	}

	log.Printf("authproxy listening on http://%s -> %s", cfg.Listen, upstream)
	log.Printf("loaded %d deny rule(s) from %s", len(cfg.Deny), *configPath)

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	go func() {
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Fatalf("listen: %v", err)
		}
	}()

	<-ctx.Done()
	log.Print("shutting down")
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = srv.Shutdown(shutdownCtx)
}
