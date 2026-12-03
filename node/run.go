package node

import (
	"context"
	"encoding/json"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"
)

// Run is the node itself, what the service starts. A SIGTERM or Ctrl-C kills the running command, answers it
// interrupted and returns.
func Run(dir string) {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
	defer stop()
	runService(ctx, dir, func(ctx context.Context) {
		n, err := open(dir)
		if err != nil {
			log.Fatalf("node: %v", err)
		}
		log.Printf("node %s %s, node key %s, hub %s, kinds %v, health on %s", n.cfg.Name, Version, n.nodeKey, n.cfg.Hub,
			n.cfg.Kinds, n.cfg.HealthAddr)
		go n.serveHealth()
		n.serve(ctx)
		log.Print("node stopped")
	})
}

type healthReply struct {
	Name    string `json:"name"`
	NodeKey string `json:"node_key"`
	HubUp   bool   `json:"hub_up"`
	Version string `json:"version"`
}

func (n *Node) healthHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /health", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(healthReply{Name: n.cfg.Name, NodeKey: n.nodeKey, HubUp: n.up.Load(), Version: Version})
	})
	return mux
}

const healthRetryEvery = 5 * time.Second

// While the address is taken the node keeps trying: orders still come through the hub.
func (n *Node) serveHealth() {
	for {
		listener, err := net.Listen("tcp", n.cfg.HealthAddr)
		if err != nil {
			n.healthFailures.failed(err, time.Now())
			time.Sleep(healthRetryEvery)
			continue
		}
		n.healthFailures.succeeded(time.Now())
		server := &http.Server{Handler: n.healthHandler(), ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 10 * time.Second,
			WriteTimeout: 10 * time.Second, IdleTimeout: time.Minute}
		log.Fatal(server.Serve(listener))
	}
}
