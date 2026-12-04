// Package checks holds the control catalogue (TRS-PRIV, TRS-HYG, TRS-GPO,
// TRS-HYB). Each control is a Go function registered with its ID, family,
// severity, French/English texts and an indicative PowerShell remediation.
// Controls only read a snapshot: they never contact the directory.
package checks

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/maxb1906/trousseau/internal/dirindex"
	"github.com/maxb1906/trousseau/internal/i18n"
	"github.com/maxb1906/trousseau/internal/model"
	"github.com/maxb1906/trousseau/internal/secdesc"
)

// Severity of a control or finding.
type Severity string

const (
	Critical Severity = "critical"
	High     Severity = "high"
	Medium   Severity = "medium"
	Info     Severity = "info"
)

// Weight of a severity in the score.
func Weight(s Severity) int {
	switch s {
	case Critical:
		return 10
	case High:
		return 6
	case Medium:
		return 3
	}
	return 1
}

// Rank orders severities (critical first).
func Rank(s Severity) int {
	switch s {
	case Critical:
		return 4
	case High:
		return 3
	case Medium:
		return 2
	case Info:
		return 1
	}
	return 0
}

// Status of a control.
type Status string

const (
	Pass         Status = "pass"
	Fail         Status = "fail"
	NotEvaluable Status = "not_evaluable"
	InfoStatus   Status = "info" // inventory, not scored
)

// Families in report order.
var Families = []string{"PRIV", "HYG", "GPO", "HYB", "PKI", "TIER"}

// Evidence is a raw value read in the directory or SYSVOL.
type Evidence struct {
	DN        string `json:"dn"`
	Attribute string `json:"attribute"`
	Value     string `json:"value"`
}

// Finding is one object in fault.
type Finding struct {
	Object      string     `json:"object"`
	DN          string     `json:"dn,omitempty"`
	Severity    Severity   `json:"severity,omitempty"` // overrides the control severity
	Message     i18n.T     `json:"message"`
	Evidence    []Evidence `json:"evidence,omitempty"`
	Remediation string     `json:"remediation,omitempty"`
}

// Outcome is what a control returns.
type Outcome struct {
	Status   Status
	Findings []Finding
	Note     i18n.T
}

// Check is a registered control.
type Check struct {
	ID       string
	Family   string
	Severity Severity
	// Effort to fix: 1 quick, 2 moderate, 3 project.
	Effort      int
	Title       i18n.T
	Summary     i18n.T
	Remediation i18n.T // general advice, the finding carries the command
	Refs        []string
	Run         func(*Ctx) Outcome
}

var registry []*Check

func register(c *Check) {
	for _, x := range registry {
		if x.ID == c.ID {
			panic("duplicate check " + c.ID)
		}
	}
	registry = append(registry, c)
}

// All returns the catalogue sorted by ID.
func All() []*Check {
	out := append([]*Check(nil), registry...)
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// Get returns a check by ID.
func Get(id string) *Check {
	for _, c := range registry {
		if c.ID == id {
			return c
		}
	}
	return nil
}

// Options are the thresholds of the checks.
type Options struct {
	Now          time.Time `json:"now"`
	DormantDays  int       `json:"dormant_days"`   // HYG-001, HYG-009
	KrbtgtDays   int       `json:"krbtgt_days"`    // HYG-005
	PwdOldDays   int       `json:"pwd_old_days"`   // HYG-004, PRIV-001
	SSOKeyDays   int       `json:"sso_key_days"`   // HYB-004
	MaxTier0     int       `json:"max_tier0"`      // PRIV-008
	MinPwdLength int       `json:"min_pwd_length"` // HYG-006
}

// DefaultOptions are the thresholds of the cadrage (§ 5).
func DefaultOptions() Options {
	return Options{DormantDays: 90, KrbtgtDays: 180, PwdOldDays: 365, SSOKeyDays: 30, MaxTier0: 5, MinPwdLength: 12}
}

// Ctx is passed to every control.
type Ctx struct {
	Snap *model.Snapshot
	Ix   *dirindex.Index
	Opt  Options
	sds  map[string]*secdesc.SD
}

// NewCtx prepares a context.
func NewCtx(s *model.Snapshot, opt Options) *Ctx {
	if opt.Now.IsZero() {
		opt.Now = s.CollectedAt
		if opt.Now.IsZero() {
			opt.Now = time.Now().UTC()
		}
	}
	d := DefaultOptions()
	if opt.DormantDays <= 0 {
		opt.DormantDays = d.DormantDays
	}
	if opt.KrbtgtDays <= 0 {
		opt.KrbtgtDays = d.KrbtgtDays
	}
	if opt.PwdOldDays <= 0 {
		opt.PwdOldDays = d.PwdOldDays
	}
	if opt.SSOKeyDays <= 0 {
		opt.SSOKeyDays = d.SSOKeyDays
	}
	if opt.MaxTier0 <= 0 {
		opt.MaxTier0 = d.MaxTier0
	}
	if opt.MinPwdLength <= 0 {
		opt.MinPwdLength = d.MinPwdLength
	}
	return &Ctx{Snap: s, Ix: dirindex.New(s), Opt: opt, sds: map[string]*secdesc.SD{}}
}

// SD parses (and caches) the descriptor of an object; nil if absent/invalid.
func (c *Ctx) SD(dn string, raw []byte) *secdesc.SD {
	if len(raw) == 0 {
		return nil
	}
	k := model.NormDN(dn)
	if sd, ok := c.sds[k]; ok {
		return sd
	}
	sd, err := secdesc.Parse(raw)
	if err != nil {
		sd = nil
	}
	c.sds[k] = sd
	return sd
}

// Days since t (-1 if unknown).
func (c *Ctx) Days(t *time.Time) int { return model.DaysSince(t, c.Opt.Now) }

// Result is the evaluated control.
type Result struct {
	ID          string    `json:"id"`
	Family      string    `json:"family"`
	Severity    Severity  `json:"severity"` // highest severity among findings when failed
	Status      Status    `json:"status"`
	Effort      int       `json:"effort"`
	Title       i18n.T    `json:"title"`
	Summary     i18n.T    `json:"summary"`
	Remediation i18n.T    `json:"remediation"`
	Refs        []string  `json:"refs,omitempty"`
	Note        i18n.T    `json:"note,omitempty"`
	Findings    []Finding `json:"findings,omitempty"`
}

// Evaluate runs every control. A panicking control is reported as not evaluable.
func Evaluate(c *Ctx) []Result {
	var out []Result
	for _, chk := range All() {
		out = append(out, run(c, chk))
	}
	return out
}

func run(c *Ctx, chk *Check) (r Result) {
	r = Result{ID: chk.ID, Family: chk.Family, Severity: chk.Severity, Effort: chk.Effort, Title: chk.Title,
		Summary: chk.Summary, Remediation: chk.Remediation, Refs: chk.Refs}
	defer func() {
		if p := recover(); p != nil {
			r.Status = NotEvaluable
			r.Note = i18n.F("Erreur interne du contrôle : %v", "Interne fout in de controle: %v", "Internal error in the control: %v", p)
			r.Findings = nil
		}
	}()
	o := chk.Run(c)
	r.Status, r.Findings, r.Note = o.Status, o.Findings, o.Note
	if (r.Status == Fail || r.Status == InfoStatus) && len(r.Findings) > 0 {
		max := Severity("")
		for i := range r.Findings {
			if r.Findings[i].Severity == "" {
				r.Findings[i].Severity = chk.Severity
			}
			if Rank(r.Findings[i].Severity) > Rank(max) {
				max = r.Findings[i].Severity
			}
		}
		r.Severity = max
	}
	sort.SliceStable(r.Findings, func(i, j int) bool {
		if Rank(r.Findings[i].Severity) != Rank(r.Findings[j].Severity) {
			return Rank(r.Findings[i].Severity) > Rank(r.Findings[j].Severity)
		}
		return strings.ToLower(r.Findings[i].Object) < strings.ToLower(r.Findings[j].Object)
	})
	return r
}

// Helpers for controls.

func pass() Outcome { return Outcome{Status: Pass} }

func passNote(t i18n.T) Outcome { return Outcome{Status: Pass, Note: t} }

func fail(f []Finding) Outcome {
	if len(f) == 0 {
		return pass()
	}
	return Outcome{Status: Fail, Findings: f}
}

func notEvaluable(t i18n.T) Outcome { return Outcome{Status: NotEvaluable, Note: t} }

func info(f []Finding, note i18n.T) Outcome {
	return Outcome{Status: InfoStatus, Findings: f, Note: note}
}

var noteSD = i18n.T{
	FR: "Non évaluable avec ce compte : les descripteurs de sécurité (nTSecurityDescriptor) n'ont pas été renvoyés.",
	NL: "Niet te evalueren met dit account: de beveiligingsdescriptors (nTSecurityDescriptor) zijn niet teruggegeven.",
	EN: "Not evaluable with this account: security descriptors (nTSecurityDescriptor) were not returned.",
}

var noteSysvol = i18n.T{
	FR: "Non évaluable avec ce compte : SYSVOL n'a pas pu être lu.",
	NL: "Niet te evalueren met dit account: SYSVOL kon niet worden gelezen.",
	EN: "Not evaluable with this account: SYSVOL could not be read.",
}

func ev(dn, attr string, v any) Evidence {
	return Evidence{DN: dn, Attribute: attr, Value: fmt.Sprint(v)}
}

func date(t *time.Time) string {
	if t == nil {
		return "—"
	}
	return t.Format("2006-01-02")
}

func uacEv(a *model.Account) Evidence {
	return ev(a.DN, "userAccountControl", fmt.Sprintf("%d (0x%X)", a.UAC, a.UAC))
}

// ps quotes a PowerShell string.
func ps(s string) string { return "'" + strings.ReplaceAll(s, "'", "''") + "'" }

// removeACEScript is the indicative command removing the ACEs of a SID on an object.
func removeACEScript(dn, sid string) string {
	return fmt.Sprintf(`$dn = %s
$sid = [Security.Principal.SecurityIdentifier]%s
$acl = Get-Acl -Path "AD:$dn"
$acl.Access | Where-Object { -not $_.IsInherited -and $_.IdentityReference.Translate([Security.Principal.SecurityIdentifier]) -eq $sid } |
  ForEach-Object { [void]$acl.RemoveAccessRule($_) }
Set-Acl -Path "AD:$dn" -AclObject $acl`, ps(dn), ps(sid))
}

func accountName(a *model.Account) string { return a.SAM }

func (c *Ctx) principalLabel(sid string) string {
	return c.Ix.Name(sid, "en")
}

// rightsString joins rights for evidence.
func rightsString(rs []secdesc.Right) string {
	s := make([]string, len(rs))
	for i, r := range rs {
		s[i] = string(r)
	}
	return strings.Join(s, ", ")
}

func plural(n int, fr, frp, en, enp string) i18n.T {
	if n > 1 {
		return i18n.T{FR: fmt.Sprintf("%d %s", n, frp), EN: fmt.Sprintf("%d %s", n, enp)}
	}
	return i18n.T{FR: fmt.Sprintf("%d %s", n, fr), EN: fmt.Sprintf("%d %s", n, en)}
}
