package web

import (
	"encoding/json"
	"fmt"
	"strings"
)

// TokensCSS renders the design system's tokens.json as CSS custom properties,
// in the names bundle.css reads. static/tokens.css is the output of this
// function for testdata/tokens.json; a test keeps the two in step.
func TokensCSS(tokensJSON []byte) (string, error) {
	var t struct {
		Name  string `json:"name"`
		Color struct {
			Themes []struct {
				ID string `json:"id"`
			} `json:"themes"`
			Tokens []struct {
				Name  string            `json:"name"`
				Value map[string]string `json:"value"`
			} `json:"tokens"`
		} `json:"color"`
		Type struct {
			Families map[string]string `json:"families"`
		} `json:"type"`
		Spacing, Radius, Layout struct {
			Tokens []struct {
				Name  string `json:"name"`
				Value string `json:"value"`
			} `json:"tokens"`
		}
	}
	if err := json.Unmarshal(tokensJSON, &t); err != nil {
		return "", err
	}
	if len(t.Color.Themes) != 2 || t.Color.Themes[0].ID != "light" || t.Color.Themes[1].ID != "dark" {
		return "", fmt.Errorf("tokens: want exactly the themes light and dark")
	}
	colors := func(theme string) string {
		var b strings.Builder
		for _, c := range t.Color.Tokens {
			fmt.Fprintf(&b, "--%s:%s;", c.Name, c.Value[theme])
		}
		return b.String()
	}
	var b strings.Builder
	fmt.Fprintf(&b, "/* %s — generated from tokens.json. Do not edit. */\n", t.Name)
	b.WriteString(":root{color-scheme:light;" + colors("light"))
	fmt.Fprintf(&b, "--font-sans:%s;--font-mono:%s;", t.Type.Families["sans"], t.Type.Families["mono"])
	for _, group := range [][]struct {
		Name  string `json:"name"`
		Value string `json:"value"`
	}{t.Spacing.Tokens, t.Radius.Tokens, t.Layout.Tokens} {
		for _, tok := range group {
			fmt.Fprintf(&b, "--%s:%s;", tok.Name, tok.Value)
		}
	}
	b.WriteString("}\n")
	b.WriteString("@media (prefers-color-scheme:dark){:root:not([data-theme=\"light\"]){color-scheme:dark;" + colors("dark") + "}}\n")
	b.WriteString(":root[data-theme=\"dark\"]{color-scheme:dark;" + colors("dark") + "}\n")
	return b.String(), nil
}
