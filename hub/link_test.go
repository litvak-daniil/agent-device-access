package hub

import "testing"

func TestParseLink(t *testing.T) {
	for text, want := range map[string]Link{
		"https://ref.example.invalid#sb_publishable_x":       {"https://ref.example.invalid", "sb_publishable_x"},
		" https://ref.example.invalid/#sb_publishable_x \n":  {"https://ref.example.invalid", "sb_publishable_x"},
		"http://127.0.0.1:54321#sb_publishable_local":        {"http://127.0.0.1:54321", "sb_publishable_local"},
		"http://localhost:54321#eyJhbGciOiJIUzI1NiJ9.e30.c2": {"http://localhost:54321", "eyJhbGciOiJIUzI1NiJ9.e30.c2"},
	} {
		link, err := ParseLink(text)
		if err != nil || link != want {
			t.Errorf("%q: %+v %v; want %+v", text, link, err, want)
		}
		if again, err := ParseLink(link.String()); err != nil || again != link {
			t.Errorf("%q printed as %q does not parse back: %+v %v", text, link.String(), again, err)
		}
	}
	for _, text := range []string{
		"", "https://ref.example.invalid", "https://ref.example.invalid#", "#sb_publishable_x",
		"http://ref.example.invalid#k", "https://ref.example.invalid/rest#k", "https://ref.example.invalid?a=b#k",
		"https://ref.example.invalid#k#j", "https://ref.example.invalid#a b", "http://127.0.0.1#k",
	} {
		if link, err := ParseLink(text); err == nil {
			t.Errorf("%q was taken as %+v", text, link)
		}
	}
}
