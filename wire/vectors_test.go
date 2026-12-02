package wire

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"
)

// vectorsFile holds an order and an invite the hub's TypeScript signer made (supabase/functions/hub/lib.test.ts makes
// them again byte for byte); this test opens them with the Go reader, which ties the two together.
const vectorsFile = "../supabase/functions/hub/testdata/vectors.json"

type vectors struct {
	Seed      string `json:"seed"`
	PublicKey string `json:"public_key"`
	Blobs     []struct {
		Typ     string          `json:"typ"`
		Payload json.RawMessage `json:"payload"`
		Blob    string          `json:"blob"`
	} `json:"blobs"`
}

func readVectors(t *testing.T) vectors {
	t.Helper()
	raw, err := os.ReadFile(vectorsFile)
	if err != nil {
		t.Fatal(err)
	}
	var v vectors
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatalf("%s: %v", vectorsFile, err)
	}
	if len(v.Blobs) != 2 || v.Blobs[0].Typ != "order" || v.Blobs[1].Typ != "invite" {
		t.Fatalf("%s holds %d blobs; want an order and an invite", vectorsFile, len(v.Blobs))
	}
	return v
}

func TestTheVectorsSeedGivesItsPublicKey(t *testing.T) {
	v := readVectors(t)
	seed, err := Seed(v.Seed)
	if err != nil {
		t.Fatal(err)
	}
	if got := B64(seed.Public().(ed25519.PublicKey)); got != v.PublicKey {
		t.Fatalf("the seed's public key is %s, the file says %s", got, v.PublicKey)
	}
}

// Each blob opens with the vectors' key into its typed payload; Go's json.Marshal of that payload is the signed bytes
// themselves (key order and the escapes of <, >, &), and they hold the payload the file shows.
func TestTheTypeScriptSignersBlobsOpenInGo(t *testing.T) {
	v := readVectors(t)
	pub, err := PublicKey(v.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range v.Blobs {
		t.Run(entry.Typ, func(t *testing.T) {
			p, _, _ := strings.Cut(entry.Blob, ".")
			signed, err := Unb64(p)
			if err != nil {
				t.Fatal(err)
			}
			var typed any
			switch entry.Typ {
			case "order":
				typed, err = OpenOrder(pub, entry.Blob)
			case "invite":
				var exp struct {
					Exp float64 `json:"exp"`
				}
				_ = json.Unmarshal(signed, &exp)
				var invite Invite
				invite, err = OpenInvite(entry.Blob, time.Unix(int64(exp.Exp)-1, 0))
				if err == nil && invite.OwnerKey != v.PublicKey {
					t.Errorf("the invite carries the owner key %s, not the vectors' %s", invite.OwnerKey, v.PublicKey)
				}
				typed = invite
			}
			if err != nil {
				t.Fatalf("the Go reader refuses the %s: %v", entry.Typ, err)
			}
			again, err := json.Marshal(typed)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(again, signed) {
				t.Errorf("Go writes the %s as\n%s\nbut the TypeScript signer signed\n%s", entry.Typ, again, signed)
			}
			var fromBlob, fromFile map[string]any
			if err := json.Unmarshal(signed, &fromBlob); err != nil {
				t.Fatal(err)
			}
			if err := json.Unmarshal(entry.Payload, &fromFile); err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(fromBlob, fromFile) {
				t.Errorf("the blob holds %v, the file's payload is %v", fromBlob, fromFile)
			}
		})
	}
}

func TestAVectorEditedByOneCharacterDoesNotOpen(t *testing.T) {
	v := readVectors(t)
	pub, err := PublicKey(v.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	blob := v.Blobs[0].Blob
	other := "A" // another base64url character, so that only the signature can refuse it
	if blob[10] == 'A' {
		other = "B"
	}
	edited := blob[:10] + other + blob[11:]
	if _, err := OpenOrder(pub, edited); !errors.Is(err, ErrBadBlob) {
		t.Fatalf("an edited order: %v, want ErrBadBlob", err)
	}
}
