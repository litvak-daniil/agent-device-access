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
	// keepCodeEvery: add writes the short code's record again while it waits, since a BEP44 item may leave the DHT
	// 2 hours after its last put.
	keepCodeEvery = time.Hour
	// checkCodeEvery: how often add reads the code's record back while it waits, to see a write of someone else.
	checkCodeEvery = 15 * time.Second
)

// published is a short code of one device and the record add wrote under it last.
type published struct {
	device    string
	code      shortcode.Code
	entries   []string
	v         []byte // the record's DNS packet
	timestamp uint64
	put       time.Time
	checked   time.Time
}

// publishCode draws a short code and publishes the invite sealed under it through every gateway (CONTRACT.md, "Short
// code").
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

// putCode writes p.entries under the code with a timestamp above the last one; one 2xx is enough. The code and the
// timestamp are stored first, so that enroll can clear the record if add stops waiting.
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

// watchCode runs while add waits. Whoever knows the code can sign under its key: a newer record than add's, or
// another one with its timestamp, is someone else's, and a device that reads it joins the invite in it, of another
// owner key. add stops there and says so. Every keepCodeEvery the record is written again.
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

// storedCode is the code add stored for the device, and the timestamp of the record written under it last.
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

// clearCode publishes the used-up record under the device's short code, so that the code reads as used, and forgets
// the code: once the device is pinned, and when add makes a new code for the same device. A failure to publish is
// said, not returned: the invite in the old record is used up or replaced, so the owner no longer reads its enrollment.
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
