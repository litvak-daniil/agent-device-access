package cli

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/litvak-daniil/agent-device-access/pkarr"
	"github.com/litvak-daniil/agent-device-access/records"
	"github.com/litvak-daniil/agent-device-access/shortcode"
)

const (
	// A BEP44 item may leave the DHT 2 hours after its last put, so add writes the code's record again while it waits.
	keepCodeEvery  = time.Hour
	checkCodeEvery = 15 * time.Second
)

type published struct {
	device    string
	code      shortcode.Code
	entries   []string
	v         []byte
	timestamp uint64
	put       time.Time
	checked   time.Time
}

func (o *owner) publishCode(device, blob string) (*published, error) {
	code, err := shortcode.New()
	if err != nil {
		return nil, err
	}
	sealed, err := code.Seal(blob)
	if err != nil {
		return nil, err
	}
	p := &published{device: device, code: code, entries: records.ShortInviteEntries(sealed)}
	return p, o.putCode(p)
}

// The code and the timestamp are stored first, so that enroll can clear the record if add stops waiting.
func (o *owner) putCode(p *published) error {
	key := p.code.RecordKey()
	v, err := pkarr.BuildRecord(key.Public().(ed25519.PublicKey), p.entries)
	if err != nil {
		return fmt.Errorf("the invite does not fit one short-code record (%w); name fewer relays with --relays", err)
	}
	timestamp := max(uint64(time.Now().UnixMicro()), p.timestamp+1)
	if err := o.store.Write(shortCodeAccount(p.device), fmt.Sprintf("%s:%d", p.code.Canonical(), timestamp)); err != nil {
		return err
	}
	results, err := o.board.put(key, p.entries, timestamp)
	if err != nil {
		return err
	}
	if !pkarr.AnyOK(results) {
		return fmt.Errorf("no gateway took the short code's record (%s); run device-access add %s again", pkarr.ResultsText(results), p.device)
	}
	p.v, p.timestamp, p.put = v, timestamp, time.Now()
	return nil
}

// Whoever knows the code can sign under its key: a record that is not add's is someone else's, and add stops.
func (o *owner) watchCode(p *published) error {
	if time.Since(p.checked) >= checkCodeEvery {
		p.checked = time.Now()
		packet, results := o.board.client.GetNewest(context.Background(), p.code.RecordKey().Public().(ed25519.PublicKey))
		if !gatewaysAnswered(packet, results) {
			return fmt.Errorf("no gateway answered the check of the short code's record (%s): add cannot tell whether someone else wrote under the code %s; run add %s again when the gateways answer", pkarr.ResultsText(results), p.code, p.device)
		}
		if packet != nil && (packet.Timestamp > p.timestamp || (packet.Timestamp == p.timestamp && !bytes.Equal(packet.V, p.v))) {
			return fmt.Errorf("someone else who knows the code %s wrote under it (a record of timestamp %d, add wrote %d): a device that joins with the code now trusts another owner key. If %s ran the lines already, `device-access enroll %s` pins it when its join printed your owner key; otherwise do not run them, run add again and keep the new code to yourself until the device ran it",
				p.code, packet.Timestamp, p.timestamp, p.device, p.device)
		}
	}
	if time.Since(p.put) >= keepCodeEvery {
		return o.putCode(p)
	}
	return nil
}

func (o *owner) storedCode(device string) (*published, bool, error) {
	stored, found, err := o.store.Read(shortCodeAccount(device))
	if err != nil || !found {
		return nil, false, err
	}
	codeText, timestampText, _ := strings.Cut(stored, ":")
	code, err := shortcode.Parse(codeText)
	if err != nil {
		return nil, false, fmt.Errorf("%s in %s: %w", shortCodeAccount(device), o.store.Where(), err)
	}
	timestamp, err := strconv.ParseUint(timestampText, 10, 64)
	if err != nil {
		return nil, false, fmt.Errorf("%s in %s has no timestamp", shortCodeAccount(device), o.store.Where())
	}
	return &published{device: device, code: code, timestamp: timestamp}, true, nil
}

// A failure to publish is said, not returned: the invite in the old record is already used up or replaced.
func (o *owner) clearCode(device string) error {
	p, found, err := o.storedCode(device)
	if err != nil || !found {
		return err
	}
	p.entries = records.ShortInviteEntries(nil)
	if err := o.putCode(p); err != nil {
		o.out.say("the short code %s still reads as unused: %v; the invite in its record is used up", p.code, err)
	} else {
		o.out.say("the short code %s reads as used now: its record is empty", p.code)
	}
	return o.store.Delete(shortCodeAccount(device))
}
