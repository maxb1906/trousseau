package checks

import (
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/maxb1906/trousseau/internal/model"
	"github.com/maxb1906/trousseau/internal/testlab"
)

func evalLab(t *testing.T, vuln bool) map[string]Result {
	lab := testlab.Clean()
	if vuln {
		lab = testlab.Vulnerable()
	}
	rs := Evaluate(NewCtx(lab.Snapshot, Options{}))
	m := map[string]Result{}
	for _, r := range rs {
		m[r.ID] = r
	}
	if os.Getenv("TRS_DUMP") != "" {
		for _, r := range rs {
			fmt.Printf("%s %-13s %-8s %s\n", r.ID, r.Status, r.Severity, r.Note.FR)
			for _, f := range r.Findings {
				fmt.Printf("    [%s] %s: %s\n", f.Severity, f.Object, f.Message.FR)
			}
		}
	}
	return m
}

func TestCatalogue(t *testing.T) {
	all := All()
	if len(all) != 47 {
		t.Fatalf("%d checks", len(all))
	}
	for _, c := range all {
		if !strings.HasPrefix(c.ID, "TRS-"+c.Family+"-") || c.Title.FR == "" || c.Title.EN == "" || c.Summary.FR == "" || c.Summary.EN == "" || c.Run == nil ||
			c.Title.NL == "" || c.Summary.NL == "" || (c.Remediation.FR != "" && c.Remediation.NL == "") {
			t.Errorf("%s incomplete", c.ID)
		}
		if c.Effort < 1 || c.Effort > 3 || Rank(c.Severity) == 0 {
			t.Errorf("%s effort/severity", c.ID)
		}
	}
}

// TestVulnerableLab: every trap of the lab is detected (M1–M4 criteria).
func TestVulnerableLab(t *testing.T) {
	m := evalLab(t, true)
	wantFail := map[string][]string{
		"TRS-PRIV-001": {"svc_sql", "svc_web"}, "TRS-PRIV-002": {"j.martin"}, "TRS-PRIV-003": {"SRV-ERP$"},
		"TRS-PRIV-004": {"SRV-WEB$"}, "TRS-PRIV-005": {"DC1$"}, "TRS-PRIV-006": {`LAB\backup_sync`},
		"TRS-PRIV-007": {"AdminSDHolder", "SQL Admins", "Serveurs", "Serveurs-Base"}, "TRS-PRIV-009": {"migr.user"},
		"TRS-PRIV-010": {"lab.local"}, "TRS-PRIV-011": {"Admins-Workstations"},
		"TRS-HYG-001": {"old.admin"}, "TRS-HYG-002": {"Administrator", "svc_sql"}, "TRS-HYG-003": {"test.user"},
		"TRS-HYG-004": {"svc_sql"}, "TRS-HYG-005": {"krbtgt"}, "TRS-HYG-006": {"minPwdLength", "lockoutThreshold"},
		"TRS-HYG-008": {"SRV-ERP$"}, "TRS-HYG-009": {"PC-OLD$", "disabled.admin"}, "TRS-HYG-010": {"Protected Users"},
		"TRS-HYG-011": {"LAPS"}, "TRS-HYG-012": {"Recycle Bin"}, "TRS-HYG-013": {"legacy.local"}, "TRS-HYG-014": {"Everyone"},
		"TRS-GPO-001": {"Old-Test"}, "TRS-GPO-002": {"Default Domain Controllers Policy", "Old-Test"}, "TRS-GPO-003": {"Postes-Securite"},
		"TRS-GPO-004": {`\\lab.local\NETLOGON\map-drives.vbs`}, "TRS-GPO-005": {`\\lab.local\NETLOGON\logon.bat`},
		"TRS-GPO-006": {"DC1$", "Default Domain Controllers Policy"},
		"TRS-HYB-004": {"AZUREADSSOACC$"}, "TRS-HYB-005": {"AZUREADSSOACC$"}, "TRS-HYB-006": {"adm.dupont"},
		"TRS-PKI-001": {"UtilisateurSAN (Utilisateur (SAN))"}, "TRS-PKI-003": {"Agent"}, "TRS-PKI-004": {"Ouvert"},
		"TRS-PKI-005": {"NTAuthCertificates"}, "TRS-TIER-002": {"adm.dupont"}, "TRS-TIER-003": {"lab.local"},
	}
	for id, objs := range wantFail {
		r := m[id]
		if r.Status != Fail {
			t.Errorf("%s: status %s, want fail", id, r.Status)
			continue
		}
		for _, o := range objs {
			found := false
			for _, f := range r.Findings {
				if f.Object == o {
					found = true
				}
			}
			if !found {
				t.Errorf("%s: no finding on %q", id, o)
			}
		}
	}
	for id, st := range map[string]Status{"TRS-PKI-002": Pass, "TRS-PKI-006": NotEvaluable, "TRS-PKI-007": InfoStatus, "TRS-TIER-001": InfoStatus} {
		if m[id].Status != st {
			t.Errorf("%s: %s, want %s", id, m[id].Status, st)
		}
	}
	if f := m["TRS-PKI-007"].Findings; len(f) != 1 || f[0].Severity != High {
		t.Errorf("ESC8: %+v", f)
	}
	if m["TRS-HYG-007"].Status != NotEvaluable {
		t.Error("HYG-007 must be not evaluable for a standard user")
	}
	for _, id := range []string{"TRS-HYB-001", "TRS-HYB-002", "TRS-HYB-003", "TRS-PRIV-008"} {
		if m[id].Status != InfoStatus {
			t.Errorf("%s: %s, want info", id, m[id].Status)
		}
	}
}

// TestCleanLab: no false positive on the fixed domain.
func TestCleanLab(t *testing.T) {
	for id, r := range evalLab(t, false) {
		if r.Status == Fail {
			t.Errorf("%s fails on the clean lab: %+v", id, r.Findings)
		}
	}
}

// TestNotEvaluable: without descriptors or SYSVOL, the checks say so.
func TestNotEvaluable(t *testing.T) {
	s := testlab.Vulnerable().Snapshot
	s.Domain.SD, s.AdminSDHolder = nil, nil
	for _, g := range s.Groups {
		g.SD = nil
	}
	for _, o := range s.OUs {
		o.SD = nil
	}
	for _, g := range s.GPOs {
		g.SD, g.GPT = nil, &model.GPT{Error: "access denied"}
	}
	s.Netlogon = nil
	s.AddGap(model.GapNTFSACL, "x")
	m := map[string]Result{}
	for _, r := range Evaluate(NewCtx(s, Options{})) {
		m[r.ID] = r
	}
	for _, id := range []string{"TRS-PRIV-006", "TRS-PRIV-007", "TRS-PRIV-011", "TRS-GPO-003", "TRS-GPO-004", "TRS-GPO-005", "TRS-GPO-006"} {
		if m[id].Status != NotEvaluable || m[id].Note.FR == "" {
			t.Errorf("%s: %s", id, m[id].Status)
		}
	}
}

// TestDutch: every text produced on both labs exists in Dutch.
func TestDutch(t *testing.T) {
	for _, vuln := range []bool{true, false} {
		for id, r := range evalLab(t, vuln) {
			if r.Note.FR != "" && r.Note.NL == "" {
				t.Errorf("%s: note without nl: %s", id, r.Note.FR)
			}
			for _, f := range r.Findings {
				if f.Message.FR != "" && f.Message.NL == "" {
					t.Errorf("%s: message without nl: %s", id, f.Message.FR)
				}
			}
		}
	}
}
