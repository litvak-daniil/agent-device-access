package node

import (
	"crypto/ed25519"
	"fmt"
	"time"

	"github.com/litvak-daniil/agent-device-access/wire"
)

func checkInviteExpiry(invite wire.Invite, now time.Time) error {
	if invite.Exp <= float64(now.Unix()) {
		return fmt.Errorf("the invite expired at %s; make a new one", time.Unix(int64(invite.Exp), 0).UTC().Format(time.RFC3339))
	}
	return nil
}

func inviteKey(invite wire.Invite) ed25519.PrivateKey {
	key, _ := wire.Seed(invite.InviteSeed) // wire.OpenInvite checked it
	return key
}
