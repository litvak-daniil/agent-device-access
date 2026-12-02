package hub

import (
	"fmt"
	"strings"

	"github.com/litvak-daniil/agent-device-access/wire"
)

// Link is the hub link https://<ref>.supabase.co#<publishable key>: the project's URL and its publishable key, both
// public.
type Link struct {
	URL string
	Key string
}

// ParseLink takes a trailing slash on the URL; everything else must pass wire.CheckHub.
func ParseLink(text string) (Link, error) {
	base, key, found := strings.Cut(strings.TrimSpace(text), "#")
	if !found {
		return Link{}, fmt.Errorf("%q is not a hub link https://<ref>.supabase.co#<publishable key>", text)
	}
	link := Link{URL: strings.TrimSuffix(base, "/"), Key: key}
	if err := wire.CheckHub(link.URL, link.Key); err != nil {
		return Link{}, fmt.Errorf("the hub link: %w", err)
	}
	return link, nil
}

func (l Link) String() string { return l.URL + "#" + l.Key }
