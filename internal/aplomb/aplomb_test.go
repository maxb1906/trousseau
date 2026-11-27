package aplomb

import (
	"os"
	"strings"
	"testing"

	"github.com/maxb1906/trousseau/internal/dirindex"
	"github.com/maxb1906/trousseau/internal/testlab"
)

// aplombRules are the 57 rule IDs of the Aplomb v2.0.0 catalogue.
const aplombRules = `SYS-001 SYS-002 SYS-003 SYS-004 SYS-005 SYS-006 SYS-007 SYS-008 SYS-009 SYS-010 SYS-011 SYS-012 SYS-013
SVC-001 SVC-002 SVC-003 SVC-004 SVC-005 TSK-001 TSK-002 TSK-003 TSK-004 TSK-005
ACC-001 ACC-002 ACC-003 ACC-004 ACC-005 ACC-006 ACC-007 ACC-008 ACC-009 ACC-010
BDE-001 BDE-002 BDE-003 BDE-004 BDE-005 BDE-006 DEF-001 DEF-002 DEF-003 DEF-004 DEF-005 DEF-006 DEF-007
SMB-001 SMB-002 SMB-003 SMB-004 SMB-005 SMB-006 FW-001 FW-002 FW-003 FW-004 FW-005`

// TestTableComplete: every Aplomb rule has an entry (M5 criterion), and every
// rule Aplomb documents with a GPO location is fixable or partial.
func TestTableComplete(t *testing.T) {
	tb, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	ids := strings.Fields(aplombRules)
	if len(ids) != 57 || len(tb.Rules) != 57 {
		t.Fatalf("%d ids, %d rules", len(ids), len(tb.Rules))
	}
	for _, id := range ids {
		if tb.Get(id) == nil {
			t.Errorf("%s missing", id)
		}
	}
	// Rules with a "gpo:" location in Aplomb's catalogue.
	for _, id := range strings.Fields("SYS-012 SVC-005 ACC-001 ACC-002 ACC-003 ACC-004 ACC-005 ACC-006 ACC-010 BDE-001 BDE-003 BDE-006 DEF-001 DEF-004 DEF-005 DEF-006 DEF-007 SMB-005 SMB-006 FW-001 FW-002 SYS-001 SYS-002 SYS-003 SYS-004 SYS-008 SYS-010 SYS-011") {
		if r := tb.Get(id); r == nil || r.Fixable == "false" {
			t.Errorf("%s has a GPO location in Aplomb but is not fixable here", id)
		}
	}
}

func TestExpect(t *testing.T) {
	one, three, four := "1", 3, 4
	if !(Expect{Equals: &one}).Compliant("1") || (Expect{Equals: &one}).Compliant("0") {
		t.Fatal("equals")
	}
	if !(Expect{Min: &three}).Compliant("12") || (Expect{Min: &three}).Compliant("x") {
		t.Fatal("min")
	}
	if !(Expect{Mask: &four}).Compliant("255") || (Expect{Mask: &four}).Compliant("1") {
		t.Fatal("mask")
	}
	if !(Expect{In: []string{"1", "2"}}).Compliant("2") {
		t.Fatal("in")
	}
}

func TestBridge(t *testing.T) {
	tb, _ := Load()
	ix := dirindex.New(testlab.Vulnerable().Snapshot)
	cov := DomainCoverage(tb, ix)
	status := map[string]string{}
	for _, c := range cov {
		status[c.Aplomb] = c.Status
	}
	if status["SYS-004"] != Covered || status["SYS-002"] != Conflict || status["SYS-009"] != NotFixable || status["DEF-006"] != Uncovered {
		t.Fatalf("coverage %v", status)
	}
	if _, err := os.Stat("../../testdata/aplomb-pc-001.json"); err != nil {
		t.Fatal(err)
	}
	rep, err := LoadReport("../../testdata/aplomb-pc-001.json")
	if err != nil {
		t.Fatal(err)
	}
	hb := ForHost(tb, ix, rep)
	if !hb.Found || hb.Failed != 7 {
		t.Fatalf("%+v", hb)
	}
	d := map[string]Diagnosis{}
	for _, x := range hb.Diagnoses {
		d[x.Aplomb] = x
	}
	if d["SYS-002"].Status != DiagConflict || d["SYS-002"].Winning.GPO != "Postes-Securite" || len(d["SYS-002"].Candidates) != 1 ||
		d["SYS-002"].Candidates[0].Reason != "security_filtering" {
		t.Errorf("SYS-002 %+v", d["SYS-002"])
	}
	if d["SYS-004"].Status != DiagAppliedCompliant {
		t.Errorf("SYS-004 %+v", d["SYS-004"])
	}
	if d["SYS-010"].Status != DiagNotApplied || d["SYS-010"].Candidates[0].Reason != "not_linked_above" {
		t.Errorf("SYS-010 %+v", d["SYS-010"])
	}
	if d["FW-001"].Status != DiagNotApplied && d["FW-001"].Status != DiagMissing {
		t.Errorf("FW-001 %+v", d["FW-001"])
	}
	if d["ACC-001"].Status != DiagMissing || d["ACC-001"].TargetOU != "OU=Postes,DC=lab,DC=local" {
		t.Errorf("ACC-001 %+v", d["ACC-001"])
	}
	if d["SVC-001"].Status != DiagNotFixable || d["XYZ-999"].Status != DiagUnmapped {
		t.Error("not fixable / unmapped")
	}
	if hb.Diagnoses[0].Status != DiagConflict {
		t.Error("conflicts first")
	}
}
