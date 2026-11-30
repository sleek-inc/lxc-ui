package audit

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestRecordAndRecent(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.log")
	var mirror bytes.Buffer
	l := Open(path, &mirror)
	t0 := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)
	add := func(i int, project, action, inst string, ok bool) {
		if err := l.Record(Entry{Time: t0.Add(time.Duration(i) * time.Minute), Email: project + "@example.com",
			Project: project, Action: action, Instance: inst, OK: ok}); err != nil {
			t.Fatal(err)
		}
	}
	add(0, "alice", "launch", "web-01", true)
	add(1, "bob", "launch", "api-01", true)
	add(2, "alice", "launch", "db-01", true)
	add(3, "alice", "stop", "web-01", true)
	add(4, "alice", "delete", "db-01", false)

	got, err := l.Recent("alice", "", 10)
	if err != nil || len(got) != 4 {
		t.Fatalf("Recent(alice) = %d entries, %v", len(got), err)
	}
	if got[0].Action != "delete" || got[0].OK || got[3].Action != "launch" || got[3].Instance != "web-01" {
		t.Errorf("order or content wrong: %+v", got)
	}
	// One project never sees another's entries.
	for _, e := range got {
		if e.Project != "alice" {
			t.Errorf("alice's activity contains %+v", e)
		}
	}
	if got, _ := l.Recent("bob", "", 10); len(got) != 1 || got[0].Instance != "api-01" {
		t.Errorf("Recent(bob) = %+v", got)
	}
	if got, _ := l.Recent("alice", "web-01", 10); len(got) != 2 {
		t.Errorf("Recent(alice, web-01) = %+v", got)
	}
	if got, _ := l.Recent("alice", "", 2); len(got) != 2 || got[0].Action != "delete" {
		t.Errorf("max not honoured: %+v", got)
	}
	if got, _ := l.Recent("carol", "", 10); len(got) != 0 {
		t.Errorf("Recent(carol) = %+v", got)
	}
	if fi, _ := os.Stat(path); fi.Mode().Perm() != 0o600 {
		t.Errorf("log mode = %v", fi.Mode().Perm())
	}
	if n := strings.Count(mirror.String(), "audit {"); n != 5 {
		t.Errorf("mirror got %d lines", n)
	}
}

func TestRecentSurvivesDamageAndAbsence(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.log")
	l := Open(path, nil)
	if got, err := l.Recent("alice", "", 10); err != nil || got != nil {
		t.Fatalf("missing file: %v, %v", got, err)
	}
	l.Record(Entry{Project: "alice", Action: "launch", Instance: "a", OK: true})
	f, _ := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0)
	f.WriteString("{not json\n\n")
	f.Close()
	l.Record(Entry{Project: "alice", Action: "stop", Instance: "a", OK: true})
	got, err := l.Recent("alice", "", 10)
	if err != nil || len(got) != 2 {
		t.Fatalf("damaged file: %+v, %v", got, err)
	}
}

func TestRecordReportsAnUnwritableFile(t *testing.T) {
	var mirror bytes.Buffer
	l := Open(filepath.Join(t.TempDir(), "no", "such", "dir", "audit.log"), &mirror)
	if err := l.Record(Entry{Project: "alice", Action: "launch"}); err == nil {
		t.Fatal("no error for an unwritable log")
	}
	if !strings.Contains(mirror.String(), `"action":"launch"`) {
		t.Fatal("the mirror lost the entry when the file failed")
	}
}
