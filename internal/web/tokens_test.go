package web

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"strings"
	"testing"
)

// bundle.css is the design system's stylesheet. This is the SHA-256 the
// design system artifact publishes for project/components/bundle.css.
const bundleSHA256 = "cae60ae4430d13a0f2fd9ac52a93678ebca4d034bc0c8de1f0b1e4ab3d8dc432"

func TestBundleCSSIsTheDesignSystemsFile(t *testing.T) {
	b, err := os.ReadFile("static/bundle.css")
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(b)
	if got := hex.EncodeToString(sum[:]); got != bundleSHA256 {
		t.Fatalf("static/bundle.css has been edited: sha256 %s, want %s", got, bundleSHA256)
	}
}

// Run with LXCUI_UPDATE=1 to regenerate static/tokens.css after the design
// system's tokens.json changes.
func TestTokensCSSMatchesTokensJSON(t *testing.T) {
	src, err := os.ReadFile("testdata/tokens.json")
	if err != nil {
		t.Fatal(err)
	}
	want, err := TokensCSS(src)
	if err != nil {
		t.Fatal(err)
	}
	if os.Getenv("LXCUI_UPDATE") == "1" {
		if err := os.WriteFile("static/tokens.css", []byte(want), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	got, err := os.ReadFile("static/tokens.css")
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != want {
		t.Fatal("static/tokens.css is out of step with testdata/tokens.json; rerun with LXCUI_UPDATE=1")
	}
	for _, v := range []string{"--bg:#f6f7f9", "--bg:#0d1322", "--accent:#1f4fd8", "--accent:#8aaaff", "--space-4:16px",
		"--radius-lg:10px", "--topbar-height:48px", "--control-height:32px", "--content-max:1200px", "--font-mono:ui-monospace"} {
		if !strings.Contains(want, v) {
			t.Errorf("tokens.css lacks %s", v)
		}
	}
}

// Every custom property the stylesheets read is defined by the tokens, and
// the app's own additions use no literal colours.
func TestStylesheetsOnlyUseTokens(t *testing.T) {
	tokens, _ := os.ReadFile("static/tokens.css")
	for _, f := range []string{"static/bundle.css", "static/app.css"} {
		css, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		s := string(css)
		for i := strings.Index(s, "var(--"); i >= 0; i = strings.Index(s, "var(--") {
			s = s[i+4:]
			name := s[:strings.IndexAny(s, "),")]
			if !strings.Contains(string(tokens), name+":") {
				t.Errorf("%s uses %s, which tokens.css does not define", f, name)
			}
		}
	}
	app, _ := os.ReadFile("static/app.css")
	body := string(app)[strings.Index(string(app), "*/"):]
	for _, lit := range []string{"#", "rgb(", "hsl("} {
		if strings.Contains(body, lit) {
			t.Errorf("app.css contains a literal colour (%q)", lit)
		}
	}
	for _, line := range strings.Split(body, "\n") {
		sel := strings.SplitN(line, "{", 2)[0]
		for _, part := range strings.FieldsFunc(sel, func(r rune) bool { return strings.ContainsRune(" ,>+~:()", r) }) {
			if strings.HasPrefix(part, ".") && !strings.HasPrefix(part, ".lx-") && part != ".lx" {
				t.Errorf("app.css selector %q uses a class without the lx- prefix", sel)
			}
		}
	}
}
