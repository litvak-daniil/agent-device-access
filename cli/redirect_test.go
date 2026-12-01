package cli

import (
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
)

// A gateway or the issuer answering 302 is not followed: the target of the redirect is never called, and the
// caller sees the 302 itself.
func TestTheCLIFollowsNoRedirectOfAGatewayOrTheIssuer(t *testing.T) {
	var reached atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reached.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer target.Close()
	redirector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL+r.URL.Path, http.StatusFound)
	}))
	defer redirector.Close()

	t.Setenv(issuerEnv, redirector.URL)
	t.Setenv(issuerKeyEnv, "sb_publishable_test")
	iss, err := openIssuer(nil)
	if err != nil {
		t.Fatal(err)
	}
	board, err := openBoard()
	if err != nil {
		t.Fatal(err)
	}
	for name, client := range map[string]*http.Client{"issuer": iss.http, "board": board.client.HTTP} {
		resp, err := client.Get(redirector.URL + "/x")
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusFound {
			t.Errorf("%s: status %d, want the 302 itself", name, resp.StatusCode)
		}
	}
	if n := reached.Load(); n != 0 {
		t.Fatalf("the redirect target was called %d times", n)
	}
}
