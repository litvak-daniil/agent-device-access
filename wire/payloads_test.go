package wire

import "testing"

// TestCheckURLsRefusesEveryKindOfWhitespace: the lists are comma-separated in node.env, so a URL may hold no
// whitespace of any kind, not only a space, a tab and a line feed.
func TestCheckURLsRefusesEveryKindOfWhitespace(t *testing.T) {
	if err := CheckURLs("X", []string{"https://a.example"}, "https://"); err != nil {
		t.Fatal(err)
	}
	for _, space := range []string{" ", "\t", "\n", "\r", "\v", "\f", " ", " "} {
		if CheckURLs("X", []string{"https://a" + space + "b.example"}, "https://") == nil {
			t.Errorf("a URL with %q was taken", space)
		}
	}
}
