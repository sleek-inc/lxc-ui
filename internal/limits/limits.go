// Package limits holds the arithmetic of project limits: parsing and printing
// sizes, reading limits from project config, and deciding whether one more
// instance fits. The daemon enforces the same limits; this package exists so
// the page can say why before the click, in the words the design system asks
// for.
package limits

import (
	"errors"
	"fmt"
	"math"
	"strconv"
)

// Unlimited marks a limit the operator did not set.
const Unlimited = -1

var (
	ErrInstanceLimit = errors.New("instance limit reached")
	ErrMemoryLimit   = errors.New("memory limit reached")
	ErrBadRequest    = errors.New("memory request must be positive")
	ErrSize          = errors.New("not a size")
)

// Limits is what the operator allows a project.
type Limits struct {
	Instances   int   // Unlimited when unset
	MemoryBytes int64 // Unlimited when unset
}

// Usage is what a project currently holds. MemoryBytes is the sum of the
// instances' limits.memory: what is allocated, not what is in use.
type Usage struct {
	Instances   int
	MemoryBytes int64
}

var units = []struct {
	suffix string
	mult   int64
}{
	// Longest suffixes first so that "MiB" is not read as "B".
	{"EiB", 1 << 60}, {"PiB", 1 << 50}, {"TiB", 1 << 40}, {"GiB", 1 << 30}, {"MiB", 1 << 20}, {"KiB", 1 << 10},
	{"EB", 1e18}, {"PB", 1e15}, {"TB", 1e12}, {"GB", 1e9}, {"MB", 1e6}, {"kB", 1e3},
	{"B", 1},
}

// ParseSize reads an Incus size: a whole number of bytes with an optional
// unit, such as 512MiB, 8GiB or 2GB. Percentages are not sizes.
func ParseSize(s string) (int64, error) {
	num, mult := s, int64(1)
	for _, u := range units {
		if len(s) > len(u.suffix) && s[len(s)-len(u.suffix):] == u.suffix {
			num, mult = s[:len(s)-len(u.suffix)], u.mult
			break
		}
	}
	if num == "" {
		return 0, fmt.Errorf("%w: %q", ErrSize, s)
	}
	for i := 0; i < len(num); i++ {
		if num[i] < '0' || num[i] > '9' {
			return 0, fmt.Errorf("%w: %q", ErrSize, s)
		}
	}
	n, err := strconv.ParseInt(num, 10, 64)
	if err != nil || (n != 0 && n > math.MaxInt64/mult) {
		return 0, fmt.Errorf("%w: %q is out of range", ErrSize, s)
	}
	return n * mult, nil
}

// FormatSize prints bytes for people, in binary units with a space, the way
// the design system writes them: "212 MiB", "1.4 GiB".
func FormatSize(b int64) string {
	if b < 0 {
		b = 0
	}
	const mib, gib = 1 << 20, 1 << 30
	if b < gib {
		return strconv.FormatInt((b+mib/2)/mib, 10) + " MiB"
	}
	tenths := (b*10 + gib/2) / gib
	if tenths%10 == 0 {
		return strconv.FormatInt(tenths/10, 10) + " GiB"
	}
	return fmt.Sprintf("%d.%d GiB", tenths/10, tenths%10)
}

// IncusSize prints bytes the way an Incus config value and CLI flag take
// them: "1GiB", "512MiB", or plain bytes when no unit divides evenly.
func IncusSize(b int64) string {
	switch {
	case b > 0 && b%(1<<30) == 0:
		return strconv.FormatInt(b>>30, 10) + "GiB"
	case b > 0 && b%(1<<20) == 0:
		return strconv.FormatInt(b>>20, 10) + "MiB"
	}
	return strconv.FormatInt(b, 10)
}

func count(cfg map[string]string, key string) (int, error) {
	v, ok := cfg[key]
	if !ok || v == "" {
		return Unlimited, nil
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < 0 {
		return 0, fmt.Errorf("project %s=%q is not a count", key, v)
	}
	return n, nil
}

// FromProjectConfig reads limits.instances, limits.containers and
// limits.memory from a project's config. The console only launches
// containers, so the smaller of the two counts is the ceiling.
func FromProjectConfig(cfg map[string]string) (Limits, error) {
	l := Limits{Instances: Unlimited, MemoryBytes: Unlimited}
	for _, key := range []string{"limits.instances", "limits.containers"} {
		n, err := count(cfg, key)
		if err != nil {
			return Limits{}, err
		}
		if n != Unlimited && (l.Instances == Unlimited || n < l.Instances) {
			l.Instances = n
		}
	}
	if v := cfg["limits.memory"]; v != "" {
		b, err := ParseSize(v)
		if err != nil {
			return Limits{}, fmt.Errorf("project limits.memory: %w", err)
		}
		l.MemoryBytes = b
	}
	return l, nil
}

// Remaining returns the free instance slots and free memory, never negative.
// An unset limit comes back as Unlimited.
func (l Limits) Remaining(u Usage) (slots int, memory int64) {
	slots, memory = Unlimited, Unlimited
	if l.Instances != Unlimited {
		slots = max(l.Instances-u.Instances, 0)
	}
	if l.MemoryBytes != Unlimited {
		memory = max(l.MemoryBytes-u.MemoryBytes, 0)
	}
	return slots, memory
}

type limitError struct {
	kind error
	msg  string
}

func (e *limitError) Error() string { return e.msg }
func (e *limitError) Unwrap() error { return e.kind }

// CheckLaunch decides whether an instance with the given memory limit fits.
// Its error text is written for the page: what is exhausted and what to do.
func CheckLaunch(project string, l Limits, u Usage, memory int64) error {
	if memory <= 0 {
		return ErrBadRequest
	}
	slots, free := l.Remaining(u)
	if slots == 0 {
		return &limitError{ErrInstanceLimit, fmt.Sprintf(
			"Project %s is at its limit of %d instances. Delete one or ask your operator to raise the limit.", project, l.Instances)}
	}
	if free != Unlimited && memory > free {
		return &limitError{ErrMemoryLimit, fmt.Sprintf(
			"Project %s has %s of memory left. Choose a smaller limit or delete an instance.", project, FormatSize(free))}
	}
	return nil
}
