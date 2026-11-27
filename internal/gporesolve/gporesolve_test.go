package gporesolve

import (
	"testing"

	"github.com/maxb1906/trousseau/internal/dirindex"
	"github.com/maxb1906/trousseau/internal/testlab"
)

func TestParseGPLink(t *testing.T) {
	ls := ParseGPLink("[LDAP://cn={A1B2C3D4-0000-0000-0000-000000000001},cn=policies,cn=system,DC=x;0][LDAP://CN={a1b2c3d4-0000-0000-0000-000000000002},cn=policies,cn=system,DC=x;3]", "DC=x")
	if len(ls) != 2 {
		t.Fatal(ls)
	}
	if ls[0].Order != 2 || ls[1].Order != 1 || !ls[1].Disabled || !ls[1].Enforced || ls[0].Disabled {
		t.Fatalf("%+v", ls)
	}
	if ls[1].GUID != "{A1B2C3D4-0000-0000-0000-000000000002}" {
		t.Fatal(ls[1].GUID)
	}
	if len(ParseGPLink(" ", "x")) != 0 {
		t.Fatal("empty")
	}
}

func names(es []Entry) []string {
	var out []string
	for _, e := range es {
		out = append(out, e.Name)
	}
	return out
}

func status(es []Entry, name string) string {
	for _, e := range es {
		if e.Name == name {
			return e.Status
		}
	}
	return ""
}

func TestResolveLab(t *testing.T) {
	ix := dirindex.New(testlab.Vulnerable().Snapshot)
	pc := Find(ix, "pc-001.lab.local")
	if pc == nil {
		t.Fatal("PC-001 not found")
	}
	r := ForDN(ix, pc.DN)
	got := names(r.Applied)
	want := []string{"Securite-Globale", "Postes-Securite"}
	if len(got) != len(want) || got[0] != want[0] || got[1] != want[1] {
		t.Fatalf("applied %v", got)
	}
	if status(r.NotApplied, "Default Domain Policy") != StatusBlocked {
		t.Fatalf("DDP should be blocked: %+v", r.NotApplied)
	}
	if status(r.NotApplied, "Postes-Compta") != StatusDenied {
		t.Fatalf("Compta should be filtered: %+v", r.NotApplied)
	}

	srv := Find(ix, "SRV-ERP$")
	r = ForDN(ix, srv.DN)
	got = names(r.Applied)
	if len(got) != 3 || got[0] != "Securite-Globale" || got[1] != "Serveurs-Base" || got[2] != "Default Domain Policy" {
		t.Fatalf("applied %v", got)
	}
	order := names(r.ApplicationOrder())
	if order[0] != "Default Domain Policy" || order[2] != "Securite-Globale" {
		t.Fatalf("order %v", order)
	}
	if Find(ix, "nope") != nil {
		t.Fatal("unknown computer found")
	}
	links := LinkedTo(ix)
	if len(links[testlab.GUIDOldTest]) != 0 || len(links[testlab.GUIDServeurs]) != 1 {
		t.Fatal("LinkedTo")
	}
}

func TestEnforcedOrder(t *testing.T) {
	// Two enforced links: the one closest to the domain root wins.
	es := []Entry{
		{Name: "top", Link: Link{Container: "DC=x"}},
		{Name: "mid", Link: Link{Container: "OU=a,DC=x"}},
		{Name: "mid2", Link: Link{Container: "OU=a,DC=x"}},
	}
	got := names(reverseByContainer(es))
	if got[0] != "mid" || got[1] != "mid2" || got[2] != "top" {
		t.Fatal(got)
	}
}
