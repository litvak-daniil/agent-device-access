package wire

// The public infrastructure compiled into the binary: two independent gateway hosts (pkarr.pubky.org is the same host
// as pkarr.pubky.app; dns.iroh.link did not serve other gateways' records in the probe of 2026-11-20) and three
// relays. The owner's commands take DEVICE_ACCESS_GATEWAYS and DEVICE_ACCESS_RELAYS instead; `join <code>` takes
// --gateways; a joined node takes what its invite named.
var (
	PublicGateways = []string{"https://pkarr.pubky.app", "https://relay.pkarr.org"}
	PublicRelays   = []string{"wss://relay.primal.net", "wss://nos.lol", "wss://relay.damus.io"}
)
