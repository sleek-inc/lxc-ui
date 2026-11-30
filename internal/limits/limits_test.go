package limits

import (
	"errors"
	"math"
	"strings"
	"testing"
)

func TestParseSize(t *testing.T) {
	good := map[string]int64{
		"0": 0, "1024": 1024, "512MiB": 512 << 20, "1GiB": 1 << 30, "8GiB": 8 << 30, "2KiB": 2048, "1TiB": 1 << 40,
		"1kB": 1000, "5MB": 5_000_000, "2GB": 2_000_000_000, "1B": 1, "3TB": 3_000_000_000_000,
	}
	for in, want := range good {
		got, err := ParseSize(in)
		if err != nil || got != want {
			t.Errorf("ParseSize(%q) = %d, %v; want %d", in, got, err, want)
		}
	}
	for _, in := range []string{"", "GiB", "-1GiB", "1.5GiB", "1 GiB", "1gib", "10%", "1XiB", "0x10", "1e3",
		"99999999999999999999", "9223372036854775807GiB", "+1", " 1"} {
		if got, err := ParseSize(in); err == nil {
			t.Errorf("ParseSize(%q) = %d, want error", in, got)
		}
	}
}

func TestFormatSize(t *testing.T) {
	for in, want := range map[int64]string{
		0: "0 MiB", 212 << 20: "212 MiB", 512 << 20: "512 MiB", 1 << 30: "1 GiB", 1434 << 20: "1.4 GiB",
		8 << 30: "8 GiB", 1536 << 20: "1.5 GiB", 100: "0 MiB", (1 << 20) - 1: "1 MiB", 1023 << 20: "1023 MiB",
	} {
		if got := FormatSize(in); got != want {
			t.Errorf("FormatSize(%d) = %q, want %q", in, got, want)
		}
	}
	if got := IncusSize(1 << 30); got != "1GiB" {
		t.Errorf("IncusSize(1GiB) = %q", got)
	}
	if got := IncusSize(512 << 20); got != "512MiB" {
		t.Errorf("IncusSize(512MiB) = %q", got)
	}
	if got := IncusSize(1000); got != "1000" {
		t.Errorf("IncusSize(1000) = %q", got)
	}
}

func TestFromProjectConfig(t *testing.T) {
	l, err := FromProjectConfig(map[string]string{"limits.containers": "6", "limits.memory": "8GiB", "restricted": "true"})
	if err != nil || l.Instances != 6 || l.MemoryBytes != 8<<30 {
		t.Fatalf("got %+v, %v", l, err)
	}
	l, err = FromProjectConfig(map[string]string{"limits.instances": "4", "limits.containers": "6"})
	if err != nil || l.Instances != 4 {
		t.Fatalf("the smaller of limits.instances and limits.containers must win: %+v, %v", l, err)
	}
	l, err = FromProjectConfig(map[string]string{})
	if err != nil || l.Instances != Unlimited || l.MemoryBytes != Unlimited {
		t.Fatalf("no limits: %+v, %v", l, err)
	}
	for _, bad := range []map[string]string{
		{"limits.containers": "many"}, {"limits.containers": "-1"}, {"limits.memory": "lots"}, {"limits.memory": "50%"},
	} {
		if _, err := FromProjectConfig(bad); err == nil {
			t.Errorf("FromProjectConfig(%v) accepted", bad)
		}
	}
}

func TestCheckLaunch(t *testing.T) {
	lim := Limits{Instances: 6, MemoryBytes: 8 << 30}
	gib := int64(1 << 30)

	if err := CheckLaunch("alice", lim, Usage{Instances: 3, MemoryBytes: 3584 << 20}, gib); err != nil {
		t.Fatalf("room for one more: %v", err)
	}
	// Exactly filling both limits is allowed.
	if err := CheckLaunch("alice", lim, Usage{Instances: 5, MemoryBytes: 7 * gib}, gib); err != nil {
		t.Fatalf("exact fit refused: %v", err)
	}

	err := CheckLaunch("alice", lim, Usage{Instances: 6, MemoryBytes: 2 * gib}, gib)
	if !errors.Is(err, ErrInstanceLimit) {
		t.Fatalf("at the instance limit: %v", err)
	}
	if want := "Project alice is at its limit of 6 instances. Delete one or ask your operator to raise the limit."; err.Error() != want {
		t.Errorf("message = %q\n   want  %q", err.Error(), want)
	}

	err = CheckLaunch("alice", lim, Usage{Instances: 2, MemoryBytes: 7 * gib}, 2*gib)
	if !errors.Is(err, ErrMemoryLimit) {
		t.Fatalf("over the memory limit: %v", err)
	}
	if want := "Project alice has 1 GiB of memory left. Choose a smaller limit or delete an instance."; err.Error() != want {
		t.Errorf("message = %q\n   want  %q", err.Error(), want)
	}

	// Usage already over a limit (the operator lowered it) never goes negative.
	err = CheckLaunch("alice", lim, Usage{Instances: 2, MemoryBytes: 9 * gib}, gib)
	if !errors.Is(err, ErrMemoryLimit) || !strings.Contains(err.Error(), "has 0 MiB of memory left") {
		t.Fatalf("over-committed project: %v", err)
	}

	for _, req := range []int64{0, -1, -gib} {
		if err := CheckLaunch("alice", lim, Usage{}, req); !errors.Is(err, ErrBadRequest) {
			t.Errorf("request of %d bytes: %v", req, err)
		}
	}
	// A request that would overflow the sum is refused, not wrapped around.
	if err := CheckLaunch("alice", lim, Usage{MemoryBytes: math.MaxInt64 - 1}, math.MaxInt64); err == nil {
		t.Error("overflowing request accepted")
	}

	// No limits set by the operator: anything positive goes.
	if err := CheckLaunch("alice", Limits{Instances: Unlimited, MemoryBytes: Unlimited}, Usage{Instances: 500, MemoryBytes: 1 << 50}, gib); err != nil {
		t.Errorf("unlimited project refused: %v", err)
	}
}

func TestRemaining(t *testing.T) {
	lim := Limits{Instances: 6, MemoryBytes: 8 << 30}
	n, mem := lim.Remaining(Usage{Instances: 3, MemoryBytes: 3584 << 20})
	if n != 3 || mem != (8<<30)-(3584<<20) {
		t.Errorf("Remaining = %d, %d", n, mem)
	}
	n, mem = lim.Remaining(Usage{Instances: 9, MemoryBytes: 9 << 30})
	if n != 0 || mem != 0 {
		t.Errorf("over-committed Remaining = %d, %d; want 0, 0", n, mem)
	}
	n, mem = Limits{Instances: Unlimited, MemoryBytes: Unlimited}.Remaining(Usage{Instances: 3})
	if n != Unlimited || mem != Unlimited {
		t.Errorf("unlimited Remaining = %d, %d", n, mem)
	}
}
