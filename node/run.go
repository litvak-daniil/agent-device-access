package node

import (
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"time"

	"github.com/litvak-daniil/agent-device-access/clock"
	"github.com/litvak-daniil/agent-device-access/nostr"

	"github.com/litvak-daniil/agent-device-access/wire"
)

// Version is the build's version, set with -ldflags "-X github.com/litvak-daniil/agent-device-access/node.Version=<v>".
var Version = "dev"

// Run is the node itself. launchd and the Windows service pass --env-file; systemd reads node.env itself.
func Run(envFile string) {
	runService(func() {
		if envFile != "" {
			if err := setEnvFrom(envFile); err != nil {
				log.Fatalf("config: %v", err)
			}
		}
		runNode()
	})
}

func runNode() {
	cfg, err := loadConfig()
	if err != nil {
		log.Fatalf("config: %v", err)
	}
	store, err := openStore(cfg.StateDir)
	if err != nil {
		log.Fatalf("state dir: %v", err)
	}
	priv, err := loadOrCreateKey(cfg.StateDir)
	if err != nil {
		log.Fatalf("node key: %v", err)
	}
	node, err := newNode(cfg, priv, store, clock.New())
	if err != nil {
		log.Fatalf("state: %v", err)
	}
	board, err := newBoard(node)
	if err != nil {
		log.Fatalf("state: %v", err)
	}
	link := newLink(node)
	link.start()
	go node.pruneLoop()
	go board.run()
	log.Printf("node %s %s, key %s, nostr %s, direct port %s, gateways %v, relays %v, kinds %v", cfg.Name, Version,
		wire.B64(node.pub), nostr.PubKeyHex(node.transport.Nostr), cfg.DirectAddr, cfg.Gateways, cfg.Relays, cfg.kindList())
	serveDirect(cfg.DirectAddr, directHandler(node, link))
}

func setEnvFrom(path string) error {
	env, err := readEnvFile(path)
	if err != nil {
		return err
	}
	for name, value := range env {
		if err := os.Setenv(name, value); err != nil {
			return fmt.Errorf("%s: %w", path, err)
		}
	}
	return nil
}

const directRetryEvery = 5 * time.Second

// While the address is taken the node keeps trying: the device stays reachable through the relays.
func serveDirect(addr string, handler http.Handler) {
	outage := outageLog{what: "direct port " + addr}
	for {
		listener, err := net.Listen("tcp", addr)
		if err != nil {
			outage.failed(err, time.Now())
			time.Sleep(directRetryEvery)
			continue
		}
		outage.succeeded(time.Now())
		log.Fatal(directServer(handler).Serve(listener))
	}
}

// Each connection to the direct port is a file descriptor of a root process, and any local user can open one: a
// request must come in whole within these. There is no WriteTimeout: POST /orders answers when its order is done, after
// up to maxSleepS for a sleep.
const (
	directHeaderTimeout = 10 * time.Second
	directReadTimeout   = 30 * time.Second // the whole request: at most maxBodyBytes from this machine
	directIdleTimeout   = time.Minute
)

func directServer(handler http.Handler) *http.Server {
	return &http.Server{Handler: handler, ReadHeaderTimeout: directHeaderTimeout, ReadTimeout: directReadTimeout, IdleTimeout: directIdleTimeout}
}
