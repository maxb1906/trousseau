package dirindex

import (
	"testing"

	"github.com/maxb1906/trousseau/internal/model"
	"github.com/maxb1906/trousseau/internal/testlab"
)

func TestMembership(t *testing.T) {
	ix := New(testlab.Vulnerable().Snapshot)
	da := ix.GroupByRID(512)
	if da == nil {
		t.Fatal("no Domain Admins")
	}
	var sql *Member
	members := ix.MembersOf(da.DN)
	for i, m := range members {
		if m.SAM == "svc_sql" {
			sql = &members[i]
		}
	}
	if sql == nil || len(sql.Via) != 1 || sql.Via[0] != "SQL Admins" {
		t.Fatalf("nested member not found: %+v", members)
	}
	if !ix.IsPrivileged(sql.DN) || !ix.IsTier0Member(sql.DN) {
		t.Fatal("svc_sql should be privileged")
	}
	// Primary group: every user is a member of Domain Users.
	du := ix.GroupByRID(513)
	if len(ix.MembersOf(du.DN)) < 10 {
		t.Fatal("primary group members missing")
	}
	pc := ix.ByDN("CN=PC-001,OU=Postes," + testlab.NC)
	sids := ix.SIDsOf(pc.DN)
	if !sids[ix.DomainRID(515)] || !sids["S-1-5-11"] {
		t.Fatalf("token %v", sids)
	}
	// Foreign security principals.
	pre := ix.BySID("S-1-5-32-554")
	found := false
	for _, m := range ix.MembersOf(pre.DN) {
		if m.SID == "S-1-1-0" && m.Kind == KindFSP {
			found = true
		}
	}
	if !found {
		t.Fatal("FSP Everyone not resolved")
	}
	if ix.Name("S-1-5-11", "en") != "Authenticated Users" || ix.Name(da.SID, "fr") != `LAB\Domain Admins` {
		t.Fatal("names")
	}
	if !ix.Broad(ix.DomainRID(513)) || ix.Broad(da.SID) || !ix.AdminSID(da.SID) {
		t.Fatal("broad/admin")
	}
	if len(ix.PrivilegedGroups()) < 9 {
		t.Fatalf("privileged groups: %d", len(ix.PrivilegedGroups()))
	}
	_ = model.CN
}
