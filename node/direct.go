package node

import (
	"encoding/json"
	"io"
	"log"
	"net/http"

	"github.com/litvak-daniil/agent-device-access/wire"
)

// maxBodyBytes is the largest order message the node takes on its direct port.
const maxBodyBytes = 1 << 20

// directHandler serves the node's own port: POST /orders, GET /journal, GET /health.
func directHandler(node *Node, link *Link) http.Handler {
	mux := http.NewServeMux()

	mux.HandleFunc("POST /orders", func(w http.ResponseWriter, req *http.Request) {
		// As on the channel (E18): until the time sources agree, an order window would be checked against a stale
		// local clock, and its refusal remembered.
		if !node.clock.Settled() {
			writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "the time sources have not agreed on the time yet; try again"})
			return
		}
		body, err := io.ReadAll(http.MaxBytesReader(w, req.Body, maxBodyBytes))
		var msg wire.OrderMessage
		if err != nil || json.Unmarshal(body, &msg) != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "body must be an order message"})
			return
		}
		handled, err := node.Handle(msg, "direct")
		if err != nil {
			// Going on would let the next order overwrite running.json (a repeat of this one would run again) and
			// append after a line the failed write left torn; the next start settles both.
			log.Fatalf("order via the direct port: cannot write the answer to disk: %v", err)
		}
		if handled.repeat {
			logRepeat(handled.orderID)
		}
		writeJSON(w, http.StatusOK, map[string]string{"answer": handled.answer})
	})

	mux.HandleFunc("GET /journal", func(w http.ResponseWriter, req *http.Request) {
		writeJSON(w, http.StatusOK, node.journalCopy())
	})

	mux.HandleFunc("GET /health", func(w http.ResponseWriter, req *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{"name": node.cfg.Name, "node_key": wire.B64(node.pub), "link_up": link.up(), "relays": link.relaysUp()})
	})

	return mux
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}
