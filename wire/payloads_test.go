package wire

import "testing"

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
