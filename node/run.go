package node

import (
	"log"
	"net"
	"net/http"
	"time"

	"github.com/litvak-daniil/agent-device-access/clock"
	"github.com/litvak-daniil/agent-device-access/nostr"

	"github.com/litvak-daniil/agent-device-access/wire"
)

// Version is the build's version, set with -ldflags "-X github.com/litvak-daniil/agent-device-access/node.Version=<v>".
var Version = "dev"

// Run is the node itself, configured by environment (CONTRACT.md, "Node behaviour"): what the unit starts.
func Run() {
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
	go board.run()
	log.Printf("node %s %s, key %s, nostr %s, direct port %s, gateways %v, relays %v, kinds %v", cfg.Name, Version,
		wire.B64(node.pub), nostr.PubKeyHex(node.transport.Nostr), cfg.DirectAddr, cfg.Gateways, cfg.Relays, cfg.kindList())
	serveDirect(cfg.DirectAddr, directHandler(node, link))
}

// directRetryEvery is how often the node tries again to listen on a direct port that another program holds.
const directRetryEvery = 5 * time.Second

// serveDirect serves the direct port. While its address is taken the node keeps trying, since the channel does not
// need it: the device stays reachable through the relays.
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
		log.Fatal(http.Serve(listener, handler))
	}
}
