// Trousseau — read-only audit of Active Directory and of the Entra ID hybrid link.
//
// Without arguments (double-click), the graphical interface opens; if it
// cannot (no WebView2, typical on Windows Server), the audit runs in the
// console. With arguments, the command line is used:
//
//	trousseau audit [--dc dc01.lab.local] [--lent] [--out dossier] [--aplomb rapport.json]
//	trousseau gpo-effectives <ordinateur>
//	trousseau export [--out inventaire.json]
//	trousseau controles
//	trousseau suite info|run …   (contrat v2 des consoles, voir socle/CONTRACT.md)
//
// Codes de sortie (contrat v2) : 0 OK, 1 avertissements, 2 défauts critiques
// ou élevés, 3 erreur, 4 interrompu, 7 mauvaise utilisation.
package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"runtime/debug"
	"sort"
	"strings"

	"github.com/maxb1906/socle/v2/suite"

	"github.com/maxb1906/trousseau/internal/checks"
	"github.com/maxb1906/trousseau/internal/engine"
	"github.com/maxb1906/trousseau/internal/gporesolve"
	"github.com/maxb1906/trousseau/internal/i18n"
	"github.com/maxb1906/trousseau/internal/model"
	"github.com/maxb1906/trousseau/internal/report"
	"github.com/maxb1906/trousseau/internal/winutil"
)

// version is injected at build time: -ldflags "-X main.version=1.0.0".
var version = "dev"

type env struct {
	ctx    context.Context
	lang   string
	stdout io.Writer
	stderr io.Writer
}

func (e *env) T(key string, pairs ...string) string { return i18n.S(e.lang, key, pairs...) }

func (e *env) fail(err error) int {
	fmt.Fprintln(e.stderr, e.T("cli.error", "error", err.Error()))
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return suite.ExitInterrupted
	}
	return suite.ExitError
}

// guiShown: the window opened, the console was released (no pause at exit).
var guiShown bool

func main() {
	engine.Version = version
	// Mode suite (consoles) : jamais d'interface ni de pause.
	if suite.IsSuiteCommand(os.Args[1:]) {
		os.Exit(runSuite(os.Args[2:]))
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	code := func() (code int) {
		defer func() {
			if r := recover(); r != nil {
				fmt.Fprintf(os.Stderr, "panic: %v\n%s\n", r, debug.Stack())
				code = suite.ExitError
			}
			if winutil.LaunchedAlone() && !guiShown {
				fmt.Fprintln(os.Stderr)
				fmt.Fprintln(os.Stderr, "Appuyez sur Entrée pour fermer cette fenêtre. / Press Enter to close this window.")
				bufio.NewReader(os.Stdin).ReadString('\n')
			}
		}()
		return run(ctx, os.Args[1:], os.Stdout, os.Stderr)
	}()
	stop()
	os.Exit(code)
}

var commands = map[string]func(*env, []string) int{}
var order = []string{"gui", "audit", "gpo-effectives", "export", "controles", "version", "help"}

func init() {
	commands["gui"] = cmdGUI
	commands["audit"] = cmdAudit
	commands["gpo-effectives"] = cmdEffective
	commands["export"] = cmdExport
	commands["controles"] = cmdControls
	commands["controls"] = cmdControls
	commands["version"] = func(e *env, _ []string) int { fmt.Fprintln(e.stdout, version); return 0 }
	commands["help"] = func(e *env, _ []string) int { usage(e, e.stdout); return 0 }
}

func usage(e *env, w io.Writer) {
	fmt.Fprintln(w, e.T("cli.usage"))
	fmt.Fprintln(w, e.T("cli.commands"))
	for _, c := range order {
		fmt.Fprintf(w, "  %-15s %s\n", c, e.T("cmd."+c))
	}
	fmt.Fprintln(w, e.T("cli.global"))
}

func run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	e := &env{ctx: ctx, lang: i18n.Detect(), stdout: stdout, stderr: stderr}
	// Global --lang before the command.
	if len(args) >= 2 && (args[0] == "--lang" || args[0] == "-lang") {
		e.lang, args = i18n.Normalize(args[1]), args[2:]
	}
	name := "gui"
	if len(args) > 0 {
		name, args = args[0], args[1:]
	}
	if name == "-h" || name == "--help" {
		name = "help"
	}
	c, ok := commands[name]
	if !ok {
		fmt.Fprintln(stderr, e.T("cli.unknown_command", "command", name))
		usage(e, stderr)
		return suite.ExitUsage
	}
	return c(e, args)
}

// flags are the options shared by audit, export and gpo-effectives.
type flags struct {
	fs                        *flag.FlagSet
	dc, domain, out, snapshot string
	aplomb, lang              string
	slow, noSysvol, noSchema  bool
	dormant, krbtgt, pwd, sso int
	jsonOut                   bool
}

func newFlags(e *env, name string, extra ...string) *flags {
	f := &flags{fs: flag.NewFlagSet(name, flag.ContinueOnError)}
	f.fs.SetOutput(io.Discard)
	f.fs.StringVar(&f.dc, "dc", "", "")
	f.fs.StringVar(&f.domain, "domaine", "", "")
	f.fs.StringVar(&f.domain, "domain", "", "")
	f.fs.BoolVar(&f.slow, "lent", false, "")
	f.fs.BoolVar(&f.slow, "slow", false, "")
	f.fs.BoolVar(&f.noSysvol, "sans-sysvol", false, "")
	f.fs.BoolVar(&f.noSchema, "sans-schema", false, "")
	f.fs.StringVar(&f.snapshot, "inventaire", "", "")
	f.fs.StringVar(&f.snapshot, "snapshot", "", "")
	f.fs.StringVar(&f.lang, "lang", e.lang, "")
	for _, x := range extra {
		switch x {
		case "out":
			f.fs.StringVar(&f.out, "out", "", "")
		case "aplomb":
			f.fs.StringVar(&f.aplomb, "aplomb", "", "")
		case "thresholds":
			d := checks.DefaultOptions()
			f.fs.IntVar(&f.dormant, "dormance", d.DormantDays, "")
			f.fs.IntVar(&f.krbtgt, "krbtgt", d.KrbtgtDays, "")
			f.fs.IntVar(&f.pwd, "mdp-ancien", d.PwdOldDays, "")
			f.fs.IntVar(&f.sso, "sso", d.SSOKeyDays, "")
		case "json":
			f.fs.BoolVar(&f.jsonOut, "json", false, "")
		}
	}
	return f
}

func (f *flags) parse(e *env, args []string) (int, bool) {
	err := f.fs.Parse(args)
	if err == nil {
		e.lang = i18n.Normalize(f.lang)
		return 0, true
	}
	if errors.Is(err, flag.ErrHelp) {
		f.help(e, e.stdout)
		return 0, false
	}
	fmt.Fprintln(e.stderr, e.T("cli.error", "error", err.Error()))
	f.help(e, e.stderr)
	return suite.ExitUsage, false
}

func (f *flags) help(e *env, w io.Writer) {
	fmt.Fprintln(w, e.T("cli.cmd_usage", "command", f.fs.Name()))
	seen := map[string]bool{}
	f.fs.VisitAll(func(fl *flag.Flag) {
		k := "flag." + fl.Name
		if seen[k] || e.T(k) == k {
			return
		}
		seen[k] = true
		fmt.Fprintf(w, "  --%-13s %s\n", fl.Name, e.T(k))
	})
}

func (f *flags) checkOptions() checks.Options {
	return checks.Options{DormantDays: f.dormant, KrbtgtDays: f.krbtgt, PwdOldDays: f.pwd, SSOKeyDays: f.sso}
}

func (e *env) banner() {
	fmt.Fprintln(e.stderr, e.T("cli.banner", "version", version))
	fmt.Fprintln(e.stderr, e.T("cli.authorized"))
	fmt.Fprintln(e.stderr, e.T("cli.edr"))
	fmt.Fprintln(e.stderr)
}

// snapshotFor loads --inventaire or collects live.
func (e *env) snapshotFor(f *flags) (*model.Snapshot, error) {
	if f.snapshot != "" {
		fmt.Fprintln(e.stderr, e.T("cli.loading", "path", f.snapshot))
		return model.Load(f.snapshot)
	}
	e.banner()
	return engine.Collect(e.ctx, engine.CollectOptions{DC: f.dc, Domain: f.domain, Slow: f.slow, NoSysvol: f.noSysvol, NoSchema: f.noSchema,
		Progress: func(step string, i, n int) {
			fmt.Fprintf(e.stderr, "  [%2d/%d] %s\n", i, n, e.T("step."+step))
		}})
}

func cmdAudit(e *env, args []string) int {
	f := newFlags(e, "audit", "out", "aplomb", "thresholds")
	if code, ok := f.parse(e, args); !ok {
		return code
	}
	snap, err := e.snapshotFor(f)
	if err != nil {
		return e.fail(err)
	}
	r, err := engine.Analyze(snap, engine.AnalyzeOptions{Lang: e.lang, Checks: f.checkOptions(), AplombPath: f.aplomb})
	if err != nil {
		return e.fail(err)
	}
	out := f.out
	if out == "" {
		out = engine.DefaultOutDir()
	}
	saveSnap := snap
	if f.snapshot != "" {
		saveSnap = nil // already on disk
	}
	files, err := engine.Save(r, saveSnap, out)
	if err != nil {
		return e.fail(err)
	}
	summary(e, r)
	fmt.Fprintln(e.stdout, e.T("cli.written"))
	for _, p := range []string{files.HTML, files.JSON, files.Markdown, files.Snapshot} {
		if p != "" {
			fmt.Fprintln(e.stdout, "  "+p)
		}
	}
	if winutil.LaunchedAlone() {
		winutil.Open(files.HTML)
	}
	return auditExit(r)
}

// auditExit : codes de sortie du contrat v2 (0 aucun défaut, 1 défauts
// moyens seulement, 2 au moins un défaut critique ou élevé).
func auditExit(r *report.Report) int {
	code := suite.ExitOK
	for _, x := range r.Results {
		if x.Status != "fail" {
			continue
		}
		switch x.Severity {
		case "critical", "high":
			return suite.ExitFail
		default:
			code = suite.ExitWarn
		}
	}
	return code
}

func summary(e *env, r *report.Report) {
	fmt.Fprintln(e.stdout)
	fmt.Fprintln(e.stdout, e.T("cli.score", "domain", r.Inventory.Domain, "score", scoreText(r.Score.Score), "grade", r.Score.Grade))
	for _, fam := range r.Score.Families {
		fmt.Fprintf(e.stdout, "  %-5s %3s/100 %s  (%s)\n", fam.Family, scoreText(fam.Score), fam.Grade, e.T("family."+fam.Family))
	}
	fmt.Fprintln(e.stdout)
	fmt.Fprintln(e.stdout, e.T("report.top"))
	for _, a := range r.Top {
		fmt.Fprintf(e.stdout, "  %2d. %-13s %-9s %s (%d)\n", a.Rank, a.ID, e.T("sev."+a.Severity), a.Title, a.Count)
	}
	ne := 0
	for _, x := range r.Results {
		if x.Status == "not_evaluable" {
			ne++
		}
	}
	if ne > 0 {
		fmt.Fprintln(e.stdout, e.T("cli.not_evaluable", "n", fmt.Sprint(ne)))
	}
	fmt.Fprintln(e.stdout)
}

func scoreText(n int) string {
	if n < 0 {
		return "—"
	}
	return fmt.Sprint(n)
}

func cmdExport(e *env, args []string) int {
	f := newFlags(e, "export", "out")
	if code, ok := f.parse(e, args); !ok {
		return code
	}
	f.snapshot = ""
	snap, err := e.snapshotFor(f)
	if err != nil {
		return e.fail(err)
	}
	out := f.out
	if out == "" {
		out = engine.SnapshotName(snap)
	}
	if err := engine.WriteSnapshot(snap, out); err != nil {
		return e.fail(err)
	}
	fmt.Fprintln(e.stdout, e.T("cli.exported", "path", out, "users", fmt.Sprint(len(snap.Users)),
		"computers", fmt.Sprint(len(snap.Computers)), "groups", fmt.Sprint(len(snap.Groups)), "gpos", fmt.Sprint(len(snap.GPOs))))
	for _, g := range snap.Gaps {
		fmt.Fprintf(e.stdout, "  ! %s — %s\n", e.T("gap."+g.Item), g.Reason)
	}
	return 0
}

func cmdEffective(e *env, args []string) int {
	f := newFlags(e, "gpo-effectives", "json")
	// The computer name may come before or after the options.
	var target string
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		target, args = args[0], args[1:]
	}
	if code, ok := f.parse(e, args); !ok {
		return code
	}
	if target == "" && f.fs.NArg() > 0 {
		target = f.fs.Arg(0)
	}
	if target == "" {
		target = winutil.Machine()
	}
	snap, err := e.snapshotFor(f)
	if err != nil {
		return e.fail(err)
	}
	ctx := checks.NewCtx(snap, checks.Options{})
	pc := gporesolve.Find(ctx.Ix, target)
	if pc == nil {
		return e.fail(errors.New(e.T("cli.computer_not_found", "name", target)))
	}
	res := gporesolve.ForDN(ctx.Ix, pc.DN)
	where := func(dn string) string {
		if model.SameDN(dn, snap.Domain.DN) {
			return snap.Domain.DNSName
		}
		return model.CN(dn)
	}
	if f.jsonOut {
		b, _ := jsonIndent(res)
		fmt.Fprintln(e.stdout, string(b))
		return 0
	}
	fmt.Fprintln(e.stdout, e.T("cli.effective_title", "name", pc.SAM, "dn", pc.DN))
	fmt.Fprintln(e.stdout, e.T("cli.effective_applied"))
	for _, x := range res.Applied {
		flag := ""
		if x.Link.Enforced {
			flag = " [" + e.T("report.enforced") + "]"
		}
		if x.WMIFilter != "" {
			flag += " [WMI]"
		}
		fmt.Fprintf(e.stdout, "  %2d. %-40s %s%s\n", x.Precedence, x.Name, where(x.Link.Container), flag)
	}
	if len(res.NotApplied) > 0 {
		fmt.Fprintln(e.stdout, e.T("cli.effective_denied"))
		sort.SliceStable(res.NotApplied, func(i, j int) bool { return res.NotApplied[i].Name < res.NotApplied[j].Name })
		for _, x := range res.NotApplied {
			fmt.Fprintf(e.stdout, "      %-40s %s (%s)\n", x.Name, e.T("reason."+x.Status), where(x.Link.Container))
		}
	}
	for _, n := range res.Notes {
		fmt.Fprintln(e.stdout, "  ! "+e.T("gpo.note."+n))
	}
	return 0
}

func cmdControls(e *env, _ []string) int {
	for _, c := range checks.All() {
		fmt.Fprintf(e.stdout, "%-13s %-9s %s\n", c.ID, e.T("sev."+string(c.Severity)), c.Title.Get(e.lang))
	}
	return 0
}
