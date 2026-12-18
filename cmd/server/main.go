// Command server runs the NetMap HTTP/SSE API, discovery engine, and optional embedded web UI.
package main

import (
	"context"
	"flag"
	"io/fs"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"netmap/internal/api"
	"netmap/internal/db"
	"netmap/internal/scanner"
	"netmap/web"
)

// main parses CLI flags, initializes SQLite storage, seeds mock data if enabled, and serves HTTP until shutdown.
func main() {
	addr := flag.String("addr", ":8080", "HTTP listen address")
	dbPath := flag.String("db", "netmap.db", "SQLite database file path")
	mockMode := flag.Bool("mock", false, "Run with simulated network topology and mock scans")
	staticDir := flag.String("static", "", "Optional directory path to serve frontend static files from")
	flag.Parse()

	store, err := db.Open(*dbPath)
	if err != nil {
		log.Fatalf("failed to open database: %v", err)
	}
	defer store.Close()

	if *mockMode {
		if err := scanner.SeedMockData(store); err != nil {
			log.Fatalf("failed to seed mock topology: %v", err)
		}
		log.Printf("mock mode enabled: seeded sample topology in %s", *dbPath)
	}

	var frontendFS fs.FS
	if *staticDir != "" {
		frontendFS = os.DirFS(*staticDir)
		log.Printf("serving frontend assets from directory: %s", *staticDir)
	} else if embeddedFS, err := web.DistFS(); err == nil && embeddedFS != nil {
		frontendFS = embeddedFS
		log.Printf("serving embedded frontend assets")
	}

	broker := api.NewBroker()
	router := api.NewRouter(store, broker, *mockMode, frontendFS)

	srv := &http.Server{
		Addr:              *addr,
		Handler:           router,
		ReadHeaderTimeout: 10 * time.Second,
	}

	go func() {
		log.Printf("netmap server listening on %s (mock=%v)", *addr, *mockMode)
		if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Fatalf("http server error: %v", err)
		}
	}()

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGINT, syscall.SIGTERM)
	<-stop

	log.Println("shutting down netmap server...")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = srv.Shutdown(ctx)
}
