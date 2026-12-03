package paths

import (
	"strings"
	"testing"

	"github.com/maxb1906/trousseau/internal/checks"
	"github.com/maxb1906/trousseau/internal/testlab"
)

func chain(p Path, lang string) string {
	var s []string
	for _, st := range p.Steps {
		s = append(s, st.Text.Get(lang))
	}
	return strings.Join(s, " → ")
}

func TestPaths(t *testing.T) {
	ps := Build(checks.NewCtx(testlab.Vulnerable().Snapshot, checks.Options{}))
	var all []string
	for _, p := range ps {
		all = append(all, chain(p, "fr"))
		if len(p.Steps) < 3 || p.Check == "" {
			t.Errorf("short path %+v", p)
		}
	}
	joined := strings.Join(all, "\n")
	for _, want := range []string{
		`LAB\Domain Users → GenericAll → GPO « Serveurs-Base » → liée à → OU Serveurs → s'applique à AADC01, SRV-ERP, SRV-WEB`,
		`Utilisateurs authentifiés → WriteProperty(member) → groupe SQL Admins → membre de → Domain Admins`,
		`Tout utilisateur du domaine → Kerberoasting (SPN) → svc_sql → membre de → Domain Admins`,
		`LAB\Helpdesk → modification de GPO → GPO « Admins-Workstations »`,
		`LAB\backup_sync → DCSync → lab.local`,
		`SRV-WEB → S4U2Self + S4U2Proxy`,
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("missing path %q in:\n%s", want, joined)
		}
	}
	if len(Build(checks.NewCtx(testlab.Clean().Snapshot, checks.Options{}))) != 1 {
		t.Error("clean lab should only show the expected connector path")
	}
}

func TestPathsDutch(t *testing.T) {
	for _, p := range Build(checks.NewCtx(testlab.Vulnerable().Snapshot, checks.Options{})) {
		for _, st := range p.Steps {
			if st.Text.NL == "" || (st.Kind == KindEffect && st.Text.NL == st.Text.FR && st.Text.FR != st.Text.EN) {
				t.Errorf("%s: step without nl: %+v", p.Check, st.Text)
			}
		}
	}
}
