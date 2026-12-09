package web

import (
	"encoding/json"
	"fmt"
	"path"
	"strings"
)

// TokensCSS renders the design system's tokens.json as CSS custom properties,
// in the names bundle.css reads. static/tokens.css is the output of this
// function for testdata/tokens.json; a test keeps the two in step.
//
// Light is the default and dark follows the OS, as before; the design system
// lists dark first because the website is always dark. Fonts are served from
// /static/ under their file's base name, never from another origin.
func TokensCSS(tokensJSON []byte) (string, error) {
	type plain struct {
		Tokens []struct {
			Name  string `json:"name"`
			Value string `json:"value"`
		} `json:"tokens"`
	}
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
			Fonts []struct {
				Family string `json:"family"`
				File   string `json:"file"`
				Weight string `json:"weight"`
			} `json:"fonts"`
			Families map[string]string `json:"families"`
		} `json:"type"`
		Shadow struct {
			Tokens []struct {
				Name  string          `json:"name"`
				Value json.RawMessage `json:"value"`
			} `json:"tokens"`
		} `json:"shadow"`
		Spacing, Radius, Layout, Easing plain
	}
	if err := json.Unmarshal(tokensJSON, &t); err != nil {
		return "", err
	}
	themes := map[string]bool{}
	for _, th := range t.Color.Themes {
		themes[th.ID] = true
	}
	if len(t.Color.Themes) != 2 || !themes["light"] || !themes["dark"] {
		return "", fmt.Errorf("tokens: want exactly the themes light and dark")
	}
	// A shadow's value is one string for every theme or a value per theme.
	shadows := map[string]map[string]string{}
	for _, s := range t.Shadow.Tokens {
		var one string
		var per map[string]string
		if json.Unmarshal(s.Value, &one) == nil {
			per = map[string]string{"light": one, "dark": one}
		} else if err := json.Unmarshal(s.Value, &per); err != nil {
			return "", fmt.Errorf("tokens: shadow %s: %v", s.Name, err)
		}
		shadows[s.Name] = per
	}
	themed := func(theme string) string {
		var b strings.Builder
		for _, c := range t.Color.Tokens {
			v, ok := c.Value[theme]
			if !ok {
				return ""
			}
			fmt.Fprintf(&b, "--%s:%s;", c.Name, v)
		}
		for _, s := range t.Shadow.Tokens {
			fmt.Fprintf(&b, "--%s:%s;", s.Name, shadows[s.Name][theme])
		}
		return b.String()
	}
	light, dark := themed("light"), themed("dark")
	if light == "" || dark == "" {
		return "", fmt.Errorf("tokens: every colour needs a light and a dark value")
	}
	var b strings.Builder
	fmt.Fprintf(&b, "/* %s — generated from tokens.json. Do not edit. */\n", t.Name)
	for _, f := range t.Type.Fonts {
		if strings.ContainsAny(f.Family+f.File+f.Weight, "\"'();{}\\<>") || !strings.HasSuffix(f.File, ".woff2") {
			return "", fmt.Errorf("tokens: font %q: want a plain family and a .woff2 file", f.Family)
		}
		fmt.Fprintf(&b, "@font-face{font-family:\"%s\";font-style:normal;font-weight:%s;font-display:swap;src:url(\"/static/%s\") format(\"woff2\")}\n",
			f.Family, f.Weight, path.Base(f.File))
	}
	b.WriteString(":root{color-scheme:light;" + light)
	fmt.Fprintf(&b, "--font-sans:%s;--font-mono:%s;", t.Type.Families["sans"], t.Type.Families["mono"])
	for _, group := range []plain{t.Spacing, t.Radius, t.Layout, t.Easing} {
		for _, tok := range group.Tokens {
			fmt.Fprintf(&b, "--%s:%s;", tok.Name, tok.Value)
		}
	}
	b.WriteString("}\n")
	b.WriteString("@media (prefers-color-scheme:dark){:root:not([data-theme=\"light\"]){color-scheme:dark;" + dark + "}}\n")
	b.WriteString(":root[data-theme=\"dark\"]{color-scheme:dark;" + dark + "}\n")
	return b.String(), nil
}
