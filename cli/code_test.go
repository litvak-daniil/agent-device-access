package cli

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/litvak-daniil/agent-device-access/pkarr"
	"github.com/litvak-daniil/agent-device-access/shortcode"
)

func TestWatchCodeFailsWhenNoGatewayAnswers(t *testing.T) {
	down := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "down", http.StatusInternalServerError)
	}))
	defer down.Close()
	code, err := shortcode.New()
	if err != nil {
		t.Fatal(err)
	}
	o := &owner{board: &board{client: &pkarr.Client{Gateways: []string{down.URL}, HTTP: http.DefaultClient}}}
	p := &published{device: "jetson-1", code: code, put: time.Now(), checked: time.Now().Add(-checkCodeEvery)}
	err = o.watchCode(p)
	if err == nil || !strings.Contains(err.Error(), "no gateway answered the check of the short code's record") {
		t.Fatalf("watchCode with no gateway answering: %v", err)
	}
}

func TestWatchCodeAcceptsAGatewayThatHoldsNoRecord(t *testing.T) {
	empty := httptest.NewServer(http.NotFoundHandler())
	defer empty.Close()
	code, err := shortcode.New()
	if err != nil {
		t.Fatal(err)
	}
	o := &owner{board: &board{client: &pkarr.Client{Gateways: []string{empty.URL}, HTTP: http.DefaultClient}}}
	p := &published{device: "jetson-1", code: code, put: time.Now(), checked: time.Now().Add(-checkCodeEvery)}
	if err := o.watchCode(p); err != nil {
		t.Fatalf("watchCode with a gateway that holds no record: %v", err)
	}
}
