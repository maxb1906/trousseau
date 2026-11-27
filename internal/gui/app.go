// Package gui exposes Trousseau to the Wails window. App holds the logic and
// is portable (tested on Linux); run_windows.go starts the WebView2 window
// and implements Shell (events, dialogs) with the Wails runtime.
package gui

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"

	"github.com/maxb1906/trousseau/internal/checks"
	"github.com/maxb1906/trousseau/internal/collect"
	"github.com/maxb1906/trousseau/internal/engine"
	"github.com/maxb1906/trousseau/internal/gporesolve"
	"github.com/maxb1906/trousseau/internal/i18n"
	"github.com/maxb1906/trousseau/internal/model"
	"github.com/maxb1906/trousseau/internal/report"
	"github.com/maxb1906/trousseau/internal/winutil"
)

// Events sent to the frontend.
const (
	EventProgress = "audit:progress"
	EventDone     = "audit:done"
	EventError    = "audit:error"
	EventReady    = "gui:ready"
)

// Shell is what the window provides.
type Shell interface {
	Emit(event string, data any)
	OpenFile(title string, patterns string) (string, error)
	ChooseDir(title string) (string, error)
	Open(path string) error
}

// App is bound to the frontend (window.go.gui.App).
type App struct {
	mu       sync.Mutex
	shell    Shell
	lang     string
	version  string
	snap     *model.Snapshot
	snapFile string // non-empty when the snapshot was loaded from disk
	analyze  engine.AnalyzeOptions
	rep      *report.Report
	cancel   context.CancelFunc
	collect  func(context.Context, engine.CollectOptions) (*model.Snapshot, error)
}

// New creates the app.
func New(version, lang string) *App {
	return &App{version: version, lang: i18n.Normalize(lang), collect: engine.Collect}
}

// setShell attaches the window.
func (a *App) setShell(s Shell) { a.shell = s }

func (a *App) emit(ev string, data any) {
	if a.shell != nil {
		a.shell.Emit(ev, data)
	}
}

// Init is what the frontend needs at start-up.
type Init struct {
	Version    string            `json:"version"`
	Lang       string            `json:"lang"`
	Strings    map[string]string `json:"strings"`
	Account    string            `json:"account"`
	Machine    string            `json:"machine"`
	Domain     string            `json:"domain"`
	CanCollect bool              `json:"can_collect"`
	Defaults   checks.Options    `json:"defaults"`
	Steps      []string          `json:"steps"`
	HasReport  bool              `json:"has_report"`
}

// Init returns the start-up data.
func (a *App) Init() Init {
	return Init{Version: a.version, Lang: a.lang, Strings: i18n.Catalog(a.lang), Account: winutil.Account(),
		Machine: winutil.Machine(), Domain: strings.ToLower(os.Getenv("USERDNSDOMAIN")), CanCollect: winutil.ACLSupported,
		Defaults: checks.DefaultOptions(), Steps: append([]string{"discover"}, collect.Steps...), HasReport: a.rep != nil}
}

// Strings returns the catalog of lang and makes it the current language.
func (a *App) Strings(lang string) map[string]string {
	a.mu.Lock()
	a.lang = i18n.Normalize(lang)
	a.mu.Unlock()
	return i18n.Catalog(lang)
}

// AuditRequest is sent by the start screen.
type AuditRequest struct {
	DC          string `json:"dc"`
	Slow        bool   `json:"slow"`
	NoSysvol    bool   `json:"no_sysvol"`
	Lang        string `json:"lang"`
	DormantDays int    `json:"dormant_days"`
	KrbtgtDays  int    `json:"krbtgt_days"`
	PwdOldDays  int    `json:"pwd_old_days"`
	SSOKeyDays  int    `json:"sso_key_days"`
	AplombPath  string `json:"aplomb_path"`
	Authorized  bool   `json:"authorized"`
}

// Progress is the payload of EventProgress.
type Progress struct {
	Step  string `json:"step"`
	Index int    `json:"index"`
	Total int    `json:"total"`
}

// ErrNotAuthorized: the user must confirm the audit is authorised.
var ErrNotAuthorized = errors.New("authorisation not confirmed")

func (r AuditRequest) analyzeOptions() engine.AnalyzeOptions {
	return engine.AnalyzeOptions{Lang: r.Lang, AplombPath: r.AplombPath,
		Checks: checks.Options{DormantDays: r.DormantDays, KrbtgtDays: r.KrbtgtDays, PwdOldDays: r.PwdOldDays, SSOKeyDays: r.SSOKeyDays}}
}

// StartAudit collects in the background; the result arrives as EventDone.
func (a *App) StartAudit(req AuditRequest) error {
	if !req.Authorized {
		return ErrNotAuthorized
	}
	a.mu.Lock()
	if a.cancel != nil {
		a.mu.Unlock()
		return errors.New("audit already running")
	}
	ctx, cancel := context.WithCancel(context.Background())
	a.cancel = cancel
	a.mu.Unlock()
	go func() {
		defer func() {
			a.mu.Lock()
			a.cancel = nil
			a.mu.Unlock()
		}()
		snap, err := a.collect(ctx, engine.CollectOptions{DC: req.DC, Slow: req.Slow, NoSysvol: req.NoSysvol,
			Progress: func(step string, i, n int) { a.emit(EventProgress, Progress{step, i, n}) }})
		if err != nil {
			a.emit(EventError, err.Error())
			return
		}
		rep, err := engine.Analyze(snap, req.analyzeOptions())
		if err != nil {
			a.emit(EventError, err.Error())
			return
		}
		a.mu.Lock()
		a.snap, a.snapFile, a.rep, a.analyze = snap, "", rep, req.analyzeOptions()
		a.mu.Unlock()
		a.emit(EventDone, rep)
	}()
	return nil
}

// Cancel stops a running audit.
func (a *App) Cancel() {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.cancel != nil {
		a.cancel()
	}
}

// Current returns the current report (nil if none).
func (a *App) Current() *report.Report {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.rep
}

// LoadSnapshot analyses an inventory JSON (offline mode). Empty path opens a dialog.
func (a *App) LoadSnapshot(path string, req AuditRequest) (*report.Report, error) {
	if path == "" && a.shell != nil {
		p, err := a.shell.OpenFile(i18n.S(a.lang, "gui.dialog.snapshot"), "*.json")
		if err != nil || p == "" {
			return nil, err
		}
		path = p
	}
	snap, err := model.Load(path)
	if err != nil {
		return nil, err
	}
	opt := req.analyzeOptions()
	if opt.Lang == "" {
		opt.Lang = a.lang
	}
	rep, err := engine.Analyze(snap, opt)
	if err != nil {
		return nil, err
	}
	a.mu.Lock()
	a.snap, a.snapFile, a.rep, a.analyze = snap, path, rep, opt
	a.mu.Unlock()
	return rep, nil
}

// Reanalyze rebuilds the report (language, thresholds or Aplomb report changed).
func (a *App) Reanalyze(req AuditRequest) (*report.Report, error) {
	a.mu.Lock()
	snap := a.snap
	a.mu.Unlock()
	if snap == nil {
		return nil, errors.New("no inventory loaded")
	}
	opt := req.analyzeOptions()
	rep, err := engine.Analyze(snap, opt)
	if err != nil {
		return nil, err
	}
	a.mu.Lock()
	a.rep, a.analyze = rep, opt
	a.mu.Unlock()
	return rep, nil
}

// ChooseAplomb opens a file dialog for an Aplomb JSON report.
func (a *App) ChooseAplomb() (string, error) {
	if a.shell == nil {
		return "", nil
	}
	return a.shell.OpenFile(i18n.S(a.lang, "gui.dialog.aplomb"), "*.json")
}

// Computers lists computer names matching prefix (autocomplete), at most 50.
func (a *App) Computers(prefix string) []string {
	a.mu.Lock()
	snap := a.snap
	a.mu.Unlock()
	if snap == nil {
		return nil
	}
	p := strings.ToLower(prefix)
	var out []string
	for _, c := range snap.Computers {
		n := strings.TrimSuffix(c.SAM, "$")
		if strings.HasPrefix(strings.ToLower(n), p) {
			out = append(out, n)
		}
	}
	sort.Strings(out)
	if len(out) > 50 {
		out = out[:50]
	}
	return out
}

// Effective resolves the GPOs applying to a computer.
func (a *App) Effective(name string) (*gporesolve.Result, error) {
	a.mu.Lock()
	snap := a.snap
	a.mu.Unlock()
	if snap == nil {
		return nil, errors.New("no inventory loaded")
	}
	ctx := checks.NewCtx(snap, checks.Options{})
	pc := gporesolve.Find(ctx.Ix, name)
	if pc == nil {
		return nil, errors.New(i18n.S(a.lang, "cli.computer_not_found", "name", name))
	}
	return gporesolve.ForDN(ctx.Ix, pc.DN), nil
}

// Save writes the reports (and the inventory after a live collection) in a
// folder chosen by the user (or dir when given). It returns the paths.
func (a *App) Save(dir string) (*report.Files, error) {
	a.mu.Lock()
	rep, snap, fromFile := a.rep, a.snap, a.snapFile != ""
	a.mu.Unlock()
	if rep == nil {
		return nil, errors.New("no report")
	}
	if dir == "" && a.shell != nil {
		d, err := a.shell.ChooseDir(i18n.S(a.lang, "gui.dialog.save"))
		if err != nil || d == "" {
			return nil, err
		}
		dir = d
	}
	if dir == "" {
		dir = engine.DefaultOutDir()
	}
	if fromFile {
		snap = nil
	}
	files, err := engine.Save(rep, snap, dir)
	if err != nil {
		return nil, err
	}
	return &files, nil
}

// OpenPath opens a written file (HTML report) or folder.
func (a *App) OpenPath(path string) error {
	if a.shell == nil {
		return nil
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		abs = path
	}
	return a.shell.Open(abs)
}

// SaveInventory writes only the raw inventory (M0 export).
func (a *App) SaveInventory() (string, error) {
	a.mu.Lock()
	snap := a.snap
	a.mu.Unlock()
	if snap == nil {
		return "", errors.New("no inventory loaded")
	}
	dir := ""
	if a.shell != nil {
		d, err := a.shell.ChooseDir(i18n.S(a.lang, "gui.dialog.save"))
		if err != nil || d == "" {
			return "", err
		}
		dir = d
	}
	p := filepath.Join(dir, engine.SnapshotName(snap))
	return p, engine.WriteSnapshot(snap, p)
}
