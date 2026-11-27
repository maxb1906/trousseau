package gui

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/maxb1906/trousseau/internal/engine"
	"github.com/maxb1906/trousseau/internal/model"
	"github.com/maxb1906/trousseau/internal/testlab"
)

type fakeShell struct {
	mu     sync.Mutex
	events []string
	done   chan struct{}
}

func (f *fakeShell) Emit(ev string, _ any) {
	f.mu.Lock()
	f.events = append(f.events, ev)
	f.mu.Unlock()
	if ev == EventDone || ev == EventError {
		close(f.done)
	}
}
func (f *fakeShell) OpenFile(string, string) (string, error) { return "", nil }
func (f *fakeShell) ChooseDir(string) (string, error)        { return "", nil }
func (f *fakeShell) Open(string) error                       { return nil }

func TestAuditFlow(t *testing.T) {
	a := New("test", "fr")
	sh := &fakeShell{done: make(chan struct{})}
	a.SetShell(sh)
	a.collect = func(_ context.Context, o engine.CollectOptions) (*model.Snapshot, error) {
		o.Progress("users", 3, 12)
		return testlab.Vulnerable().Snapshot, nil
	}
	if err := a.StartAudit(AuditRequest{}); !errors.Is(err, ErrNotAuthorized) {
		t.Fatal("authorisation must be confirmed")
	}
	if err := a.StartAudit(AuditRequest{Authorized: true, Lang: "fr"}); err != nil {
		t.Fatal(err)
	}
	select {
	case <-sh.done:
	case <-time.After(10 * time.Second):
		t.Fatal("timeout")
	}
	if a.Current() == nil || len(sh.events) != 2 || sh.events[0] != EventProgress {
		t.Fatalf("events %v", sh.events)
	}
	r, err := a.Reanalyze(AuditRequest{Lang: "en", AplombPath: "../../testdata/aplomb-pc-001.json"})
	if err != nil || r.Lang != "en" || r.Aplomb.Host == nil {
		t.Fatal(err)
	}
	if res, err := a.Effective("srv-erp"); err != nil || len(res.Applied) != 3 {
		t.Fatal(err)
	}
	if c := a.Computers("PC"); len(c) != 2 {
		t.Fatal(c)
	}
	files, err := a.Save(t.TempDir())
	if err != nil || files.Snapshot == "" {
		t.Fatal(err)
	}
	if init := a.Init(); !init.HasReport || init.Strings["report.title"] == "" {
		t.Fatal("init")
	}
}

func TestLoadSnapshot(t *testing.T) {
	a := New("test", "en")
	r, err := a.LoadSnapshot("../../testdata/lab-clean.json", AuditRequest{})
	if err != nil || r.Score.Grade != "A" {
		t.Fatal(err)
	}
}
