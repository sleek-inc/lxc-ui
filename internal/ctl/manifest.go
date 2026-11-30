package ctl

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
)

// Manifest is a release's SHA256SUMS file: one "<sha256>  <name>" line per
// release asset and per file inside the kit archive.
type Manifest map[string]string

// ParseManifest is strict: a line that is not exactly a SHA-256 and a name,
// or a name listed twice, makes the whole manifest invalid.
func ParseManifest(data []byte) (Manifest, error) {
	m := Manifest{}
	sc := bufio.NewScanner(bytes.NewReader(data))
	for n := 1; sc.Scan(); n++ {
		line := sc.Text()
		if line == "" {
			continue
		}
		sum, name, ok := strings.Cut(line, "  ")
		if !ok || len(sum) != 64 || name == "" || strings.ContainsAny(name, " \t") || strings.Contains(name, "..") || strings.HasPrefix(name, "/") {
			return nil, fmt.Errorf("manifest line %d is malformed", n)
		}
		if _, err := hex.DecodeString(sum); err != nil || sum != strings.ToLower(sum) {
			return nil, fmt.Errorf("manifest line %d: not a lowercase SHA-256", n)
		}
		if _, dup := m[name]; dup {
			return nil, fmt.Errorf("manifest lists %s twice", name)
		}
		m[name] = sum
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	if len(m) == 0 {
		return nil, fmt.Errorf("manifest is empty")
	}
	return m, nil
}

func (e *Env) manifest() (Manifest, error) {
	b, err := os.ReadFile(e.P(pathManifest))
	if err != nil {
		return nil, err
	}
	return ParseManifest(b)
}

// Prefixed returns the names under a prefix such as "kit/", sorted.
func (m Manifest) Prefixed(prefix string) []string {
	var out []string
	for name := range m {
		if strings.HasPrefix(name, prefix) {
			out = append(out, name)
		}
	}
	sort.Strings(out)
	return out
}

// Check compares data with the manifest entry for name.
func (m Manifest) Check(name string, data []byte) error {
	want, ok := m[name]
	if !ok {
		return fmt.Errorf("%s is not in the release manifest", name)
	}
	sum := sha256.Sum256(data)
	if got := hex.EncodeToString(sum[:]); got != want {
		return fmt.Errorf("%s: sha256 %s, the release manifest says %s", name, got, want)
	}
	return nil
}

func sha256File(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func short(sum string) string {
	if len(sum) < 12 {
		return sum
	}
	return sum[:4] + "…" + sum[len(sum)-4:]
}
