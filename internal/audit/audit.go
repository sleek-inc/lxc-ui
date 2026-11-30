// Package audit is the append-only record of who did what in which project.
//
// Each change a tenant makes becomes one JSON line in a file the web app
// owns, and is mirrored to standard error so that journald holds a second
// copy the app cannot rewrite. The Activity screens read the file back.
package audit

import (
	"bufio"
	"bytes"
	"encoding/json"
	"io"
	"os"
	"sync"
	"time"
)

// maxRead bounds how much of the tail of the file a page load reads.
const maxRead = 4 << 20

// Entry is one recorded action.
type Entry struct {
	Time     time.Time `json:"time"`
	Email    string    `json:"email"`
	Project  string    `json:"project"`
	Action   string    `json:"action"`
	Instance string    `json:"instance,omitempty"`
	Detail   string    `json:"detail,omitempty"`
	OK       bool      `json:"ok"`
	Error    string    `json:"error,omitempty"`
}

// Log appends entries to a file.
type Log struct {
	path   string
	mirror io.Writer
	mu     sync.Mutex
}

// Open returns a log on path. The file is created on first write with mode
// 0600. mirror may be nil.
func Open(path string, mirror io.Writer) *Log { return &Log{path: path, mirror: mirror} }

// Record appends one entry. The mirror is written even when the file fails.
func (l *Log) Record(e Entry) error {
	e.Time = e.Time.UTC().Truncate(time.Second)
	line, err := json.Marshal(e)
	if err != nil {
		return err
	}
	line = append(line, '\n')
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.mirror != nil {
		l.mirror.Write(append([]byte("audit "), line...))
	}
	f, err := os.OpenFile(l.path, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(line); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

// Recent returns up to max entries of one project, newest first. An empty
// instance means the whole project. Lines that do not parse are skipped: a
// damaged line must not hide the rest of the record.
func (l *Log) Recent(project, instance string, max int) ([]Entry, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	f, err := os.Open(l.path)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	skipFirst := false
	if fi.Size() > maxRead {
		if _, err := f.Seek(fi.Size()-maxRead, io.SeekStart); err != nil {
			return nil, err
		}
		skipFirst = true // the first line read is probably cut in half
	}
	data, err := io.ReadAll(f)
	if err != nil {
		return nil, err
	}
	var all []Entry
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		if skipFirst {
			skipFirst = false
			continue
		}
		var e Entry
		if json.Unmarshal(sc.Bytes(), &e) != nil || e.Project != project {
			continue
		}
		if instance != "" && e.Instance != instance {
			continue
		}
		all = append(all, e)
	}
	out := make([]Entry, 0, min(len(all), max))
	for i := len(all) - 1; i >= 0 && len(out) < max; i-- {
		out = append(out, all[i])
	}
	return out, nil
}
