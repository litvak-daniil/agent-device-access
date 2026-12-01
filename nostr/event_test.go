package nostr

import (
	"encoding/hex"
	"strings"
	"testing"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcec/v2/schnorr"
)

// BIP340 test vectors 0 and 1: with the vector's auxiliary randomness the library gives the exact signature.
func TestBIP340Vectors(t *testing.T) {
	vectors := []struct{ secret, pub, aux, msg, sig string }{
		{
			"0000000000000000000000000000000000000000000000000000000000000003",
			"F9308A019258C31049344F85F89D5229B531C845836F99B08601F113BCE036F9",
			"0000000000000000000000000000000000000000000000000000000000000000",
			"0000000000000000000000000000000000000000000000000000000000000000",
			"E907831F80848D1069A5371B402410364BDF1C5F8307B0084C55F1CE2DCA821525F66A4A85EA8B71E482A74F382D2CE5EBEEE8FDB2172F477DF4900D310536C0",
		},
		{
			"B7E151628AED2A6ABF7158809CF4F3C762E7160F38B4DA56A784D9045190CFEF",
			"DFF1D77F2A671C5F36183726DB2341BE58FEAE1DA2DECED843240F7B502BA659",
			"0000000000000000000000000000000000000000000000000000000000000001",
			"243F6A8885A308D313198A2E03707344A4093822299F31D0082EFA98EC4E6C89",
			"6896BD60EEAE296DB48A229FF71DFE071BDE413E6D43F917DC8DCF8C78DE33418906D11AC976ABCCB20B091292BFF4EA897EFCB639EA871CFA95F6DE339E4B0A",
		},
	}
	for i, v := range vectors {
		secret, _ := hex.DecodeString(v.secret)
		msg, _ := hex.DecodeString(v.msg)
		var aux [32]byte
		auxBytes, _ := hex.DecodeString(v.aux)
		copy(aux[:], auxBytes)
		key, _ := btcec.PrivKeyFromBytes(secret)
		if got := strings.ToUpper(PubKeyHex(key)); got != v.pub {
			t.Fatalf("vector %d pub %s", i, got)
		}
		sig, err := schnorr.Sign(key, msg, schnorr.CustomNonce(aux))
		if err != nil {
			t.Fatal(err)
		}
		if got := strings.ToUpper(hex.EncodeToString(sig.Serialize())); got != v.sig {
			t.Fatalf("vector %d sig %s", i, got)
		}
	}
}

func TestSerializationEscapesOnlyNIP01Characters(t *testing.T) {
	e := Event{PubKey: "ab", CreatedAt: 7, Kind: 25801, Tags: [][]string{{"p", "cd"}}, Content: "a\"b\\c\nd\re\tf\bg\fh<&>ü"}
	want := "[0,\"ab\",7,25801,[[\"p\",\"cd\"]],\"a\\\"b\\\\c\\nd\\re\\tf\\bg\\fh<&>ü\"]"
	if got := string(e.serialize()); got != want {
		t.Fatalf("serialize = %s\nwant        %s", got, want)
	}
}

func TestSignVerifyAndEveryChangeIsCaught(t *testing.T) {
	key, _ := btcec.NewPrivateKey()
	other, _ := btcec.NewPrivateKey()
	sign := func() Event {
		e := Event{CreatedAt: 1, Kind: 25801, Tags: [][]string{{"p", strings.Repeat("0", 64)}}, Content: "x"}
		if err := e.Sign(key); err != nil {
			t.Fatal(err)
		}
		return e
	}
	e := sign()
	if err := e.Verify(); err != nil {
		t.Fatal(err)
	}
	changes := map[string]func(*Event){
		"content":    func(e *Event) { e.Content = "y" },
		"tag":        func(e *Event) { e.Tags[0][1] = strings.Repeat("1", 64) },
		"kind":       func(e *Event) { e.Kind = 25802 },
		"created_at": func(e *Event) { e.CreatedAt = 2 },
		"pubkey":     func(e *Event) { e.PubKey = PubKeyHex(other) },
		"sig":        func(e *Event) { e.Sig = strings.Repeat("0", 128) },
	}
	for name, change := range changes {
		changed := sign()
		change(&changed)
		if err := changed.Verify(); err == nil {
			t.Fatalf("a changed %s still verifies", name)
		}
	}
	if got := e.Tag("p"); len(got) != 1 || got[0] != strings.Repeat("0", 64) || e.Tag("e") != nil {
		t.Fatalf("tags %v", got)
	}
}
