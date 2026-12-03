package wire

import (
	"crypto/ed25519"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

var testNow = time.Unix(1800000000, 0)

func TestPayloadsMarshalInTheContractsOrder(t *testing.T) {
	sender, code := "alice/claude", 0
	order := Order{V: 4, Typ: "order", OrderID: "o", Sub: "alice/claude", Host: "box", HostKey: "hk", Kind: "echo",
		Args: map[string]json.RawMessage{"text": json.RawMessage(`"hi"`)}, IssuedAt: 1.5, Exp: 301.5}
	answer := Answer{V: 4, Typ: "answer", OrderID: "o", Host: "box", Decision: "accepted", Reason: "", Sender: &sender,
		Output: "hi", ExitCode: &code}
	invite := Invite{V: 4, Typ: "invite", Name: "box", OwnerKey: "ok", Hub: "https://h.example.invalid", HubKey: "k",
		Token: "t", Kinds: []string{"echo"}, Exp: 9}
	for _, c := range []struct {
		payload any
		want    string
	}{
		{order, `{"v":4,"typ":"order","order_id":"o","sub":"alice/claude","host":"box","host_key":"hk","kind":"echo","args":{"text":"hi"},"issued_at":1.5,"exp":301.5}`},
		{answer, `{"v":4,"typ":"answer","order_id":"o","host":"box","decision":"accepted","reason":"","sender":"alice/claude","output":"hi","exit_code":0}`},
		{Answer{V: 4, Typ: "answer"}, `{"v":4,"typ":"answer","order_id":"","host":"","decision":"","reason":"","sender":null,"output":"","exit_code":null}`},
		{invite, `{"v":4,"typ":"invite","name":"box","owner_key":"ok","hub":"https://h.example.invalid","hub_key":"k","token":"t","kinds":["echo"],"exp":9}`},
	} {
		raw, err := json.Marshal(c.payload)
		if err != nil || string(raw) != c.want {
			t.Errorf("got  %s (%v)\nwant %s", raw, err, c.want)
		}
	}
}

func TestOpenOrderAndOpenAnswerCheckVAndTyp(t *testing.T) {
	key := testKey(4)
	pub := key.Public().(ed25519.PublicKey)
	sign := func(payload map[string]any) string {
		blob, err := Sign(key, payload)
		if err != nil {
			t.Fatal(err)
		}
		return blob
	}
	order := sign(map[string]any{"v": 4, "typ": "order", "order_id": "o", "kind": "echo", "args": map[string]any{}})
	if got, err := OpenOrder(pub, order); err != nil || got.OrderID != "o" || got.Kind != "echo" {
		t.Fatalf("order: %+v %v", got, err)
	}
	answer := sign(map[string]any{"v": 4, "typ": "answer", "order_id": "o", "sender": nil, "exit_code": nil})
	if got, err := OpenAnswer(pub, answer); err != nil || got.OrderID != "o" || got.Sender != nil {
		t.Fatalf("answer: %+v %v", got, err)
	}
	other := testKey(5).Public().(ed25519.PublicKey)
	if _, err := OpenOrder(other, order); err == nil {
		t.Error("an order under another key was taken")
	}
	if _, err := OpenAnswer(other, answer); err == nil {
		t.Error("an answer under another key was taken")
	}
	for _, refused := range []map[string]any{{"v": 3, "typ": "order"}, {"v": 4, "typ": "answer"}, {"typ": "order"}, {"v": "4", "typ": "order"}} {
		if _, err := OpenOrder(pub, sign(refused)); err == nil {
			t.Errorf("order %v was taken", refused)
		}
	}
	for _, refused := range []map[string]any{{"v": 3, "typ": "answer"}, {"v": 4, "typ": "order"}} {
		if _, err := OpenAnswer(pub, sign(refused)); err == nil {
			t.Errorf("answer %v was taken", refused)
		}
	}
}

func signedInvite(t *testing.T, key ed25519.PrivateKey, change map[string]any) string {
	t.Helper()
	invite := map[string]any{"v": 4, "typ": "invite", "name": "box", "owner_key": B64(key.Public().(ed25519.PublicKey)),
		"hub": "https://ref.example.invalid", "hub_key": "sb_publishable_x", "token": B64(make([]byte, 32)),
		"kinds": []string{"echo", "exec"}, "exp": testNow.Unix() + 3600}
	for k, v := range change {
		if v == nil {
			delete(invite, k)
		} else {
			invite[k] = v
		}
	}
	blob, err := Sign(key, invite)
	if err != nil {
		t.Fatal(err)
	}
	return blob
}

func TestOpenInvite(t *testing.T) {
	key := testKey(6)
	invite, err := OpenInvite(signedInvite(t, key, nil), testNow)
	if err != nil || invite.Name != "box" || invite.Hub != "https://ref.example.invalid" || invite.HubKey != "sb_publishable_x" ||
		len(invite.Kinds) != 2 || invite.Token != B64(make([]byte, 32)) {
		t.Fatalf("%+v %v", invite, err)
	}
	for _, hub := range []string{"http://127.0.0.1:54321", "http://localhost:54321"} {
		if _, err := OpenInvite(signedInvite(t, key, map[string]any{"hub": hub}), testNow); err != nil {
			t.Errorf("a local stack %s was refused: %v", hub, err)
		}
	}
	if _, err := OpenInvite(signedInvite(t, key, map[string]any{"exp": testNow.Unix() - 299}), testNow); err != nil {
		t.Errorf("an invite 299 s past its exp was refused: %v", err)
	}

	good := signedInvite(t, key, nil)
	p, sig, _ := strings.Cut(good, ".")
	stranger := testKey(7)
	for name, c := range map[string]struct {
		blob string
		want string
	}{
		"cut short":               {good[:len(good)-3], "signature does not check"},
		"no signature":            {p, "signature does not check"},
		"not b64":                 {"!!." + sig, "does not parse"},
		"an owner key cut":        {signedInvite(t, key, map[string]any{"owner_key": B64(make([]byte, 31))}), "owner_key is not b64"},
		"signed by another key":   {signedInvite(t, stranger, map[string]any{"owner_key": B64(key.Public().(ed25519.PublicKey))}), "signature does not check"},
		"v 3":                     {signedInvite(t, key, map[string]any{"v": 3}), "not an invite of contract v4"},
		"an order":                {signedInvite(t, key, map[string]any{"typ": "order"}), "not an invite of contract v4"},
		"a name with a space":     {signedInvite(t, key, map[string]any{"name": "my box"}), "name"},
		"a name of 65 characters": {signedInvite(t, key, map[string]any{"name": strings.Repeat("a", 65)}), "name"},
		"no name":                 {signedInvite(t, key, map[string]any{"name": nil}), "name"},
		"http hub":                {signedInvite(t, key, map[string]any{"hub": "http://ref.example.invalid"}), "hub URL"},
		"hub with a path":         {signedInvite(t, key, map[string]any{"hub": "https://ref.example.invalid/x"}), "hub URL"},
		"no hub key":              {signedInvite(t, key, map[string]any{"hub_key": nil}), "hub key"},
		"no kinds":                {signedInvite(t, key, map[string]any{"kinds": []string{}}), "no kind"},
		"an unknown kind":         {signedInvite(t, key, map[string]any{"kinds": []string{"echo", "shell"}}), `"shell"`},
		"expired 300 s ago":       {signedInvite(t, key, map[string]any{"exp": testNow.Unix() - 300}), "expired"},
	} {
		if _, err := OpenInvite(c.blob, testNow); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v; want an error with %q", name, err, c.want)
		}
	}
}

func TestCheckHub(t *testing.T) {
	for _, hub := range []string{"https://ref.example.invalid", "https://ref.example.invalid:8443", "http://127.0.0.1:54321", "http://localhost:1"} {
		if err := CheckHub(hub, "sb_publishable_x"); err != nil {
			t.Errorf("%s: %v", hub, err)
		}
	}
	if err := CheckHub("https://ref.example.invalid", "eyJhbGciOiJIUzI1NiJ9.e30.c2ln"); err != nil {
		t.Errorf("a legacy anon JWT was refused: %v", err)
	}
	for _, hub := range []string{
		"", "ref.example.invalid", "https://", "https://:443", "ftp://ref.example.invalid", "wss://ref.example.invalid",
		"https://ref.example.invalid/", "https://ref.example.invalid/rest", "https://ref.example.invalid?a=b",
		"https://ref.example.invalid?", "https://ref.example.invalid#k", "https://user@ref.example.invalid",
		"https://ref.example.invalid,https://other.example.invalid", "https://ref.example.invalid ", " https://ref.example.invalid",
		"https://ref.example.invalid ", "http://ref.example.invalid", "http://127.0.0.1", "http://localhost",
		"http://127.0.0.2:54321", "http://[::1]:54321", "http://localhost.example.invalid:1",
	} {
		if err := CheckHub(hub, "sb_publishable_x"); err == nil {
			t.Errorf("hub %q was taken", hub)
		}
	}
	for _, key := range []string{"", "a b", "a#b", "a\nb", "a/b"} {
		if err := CheckHub("https://ref.example.invalid", key); err == nil {
			t.Errorf("key %q was taken", key)
		}
	}
}

func TestCheckKinds(t *testing.T) {
	if err := CheckKinds(Kinds); err != nil {
		t.Fatal(err)
	}
	for _, kinds := range [][]string{nil, {}, {"echo", ""}, {"Echo"}, {"shell"}} {
		if CheckKinds(kinds) == nil {
			t.Errorf("%q was taken", kinds)
		}
	}
}
