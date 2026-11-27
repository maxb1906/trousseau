package secdesc

import (
	"encoding/hex"
	"reflect"
	"testing"
)

func TestParseSID(t *testing.T) {
	// S-1-5-21-1004336348-1177238915-682003330-512
	b, _ := hex.DecodeString("010500000000000515000000dcf4dc3b833d2b46828ba62800020000")
	s, n, err := ParseSID(b)
	if err != nil {
		t.Fatal(err)
	}
	if s != "S-1-5-21-1004336348-1177238915-682003330-512" || n != len(b) {
		t.Fatalf("got %s (%d)", s, n)
	}
	if s.RID() != 512 || s.Domain() != "S-1-5-21-1004336348-1177238915-682003330" {
		t.Fatalf("rid/domain: %d %s", s.RID(), s.Domain())
	}
	back, err := MarshalSID(s)
	if err != nil || !reflect.DeepEqual(back, b) {
		t.Fatalf("marshal: %x %v", back, err)
	}
	if _, _, err := ParseSID(b[:10]); err == nil {
		t.Fatal("truncated SID accepted")
	}
}

func TestGUIDRoundTrip(t *testing.T) {
	g := GUIDReplGetChangesAll
	b, err := MarshalGUID(g)
	if err != nil {
		t.Fatal(err)
	}
	// Mixed-endian layout: first three groups little-endian.
	if hex.EncodeToString(b) != "adf63111079cd111f79f00c04fc2dcd2" {
		t.Fatalf("binary %x", b)
	}
	if GUIDString(b) != g {
		t.Fatalf("round trip %s", GUIDString(b))
	}
}

func TestSDRoundTrip(t *testing.T) {
	in := &SD{
		Owner: "S-1-5-21-1-2-3-512",
		Group: "S-1-5-21-1-2-3-513",
		DACL: []ACE{
			{Type: AccessAllowed, Mask: FullControl, SID: LocalSystem},
			{Type: AccessAllowedObject, Mask: RightControlAccess, ObjectType: GUIDReplGetChanges, SID: "S-1-5-21-1-2-3-1105"},
			{Type: AccessAllowedObject, Flags: ContainerInherit | InheritOnly, Mask: RightWriteProp,
				ObjectType: GUIDAttrMember, InheritedObjectType: GUIDClassGroup, SID: AuthenticatedUsers},
			{Type: AccessDenied, Mask: RightDelete, SID: Everyone},
		},
	}
	b, err := Marshal(in)
	if err != nil {
		t.Fatal(err)
	}
	out, err := Parse(b)
	if err != nil {
		t.Fatal(err)
	}
	if out.Owner != in.Owner || out.Group != in.Group || !reflect.DeepEqual(out.DACL, in.DACL) {
		t.Fatalf("mismatch:\n%+v\n%+v", out, in)
	}
	// Truncations must never panic.
	for i := 0; i < len(b); i++ {
		Parse(b[:i])
	}
}

func TestParseNoDACL(t *testing.T) {
	b, _ := Marshal(&SD{Owner: LocalSystem, NoDACL: true})
	sd, err := Parse(b)
	if err != nil || !sd.NoDACL {
		t.Fatalf("%+v %v", sd, err)
	}
}

func TestDangerous(t *testing.T) {
	cases := []struct {
		ace  ACE
		want []Right
	}{
		{ACE{Type: AccessAllowed, Mask: FullControl, SID: Everyone}, []Right{GenericAll}},
		{ACE{Type: AccessAllowed, Mask: RightGenericAll, SID: Everyone}, []Right{GenericAll}},
		{ACE{Type: AccessAllowed, Mask: RightReadProp | RightListChildren | RightReadControl, SID: Everyone}, nil},
		{ACE{Type: AccessAllowed, Mask: RightWriteDACL | RightWriteProp, SID: Everyone}, []Right{WriteDACL, GenericWrite}},
		{ACE{Type: AccessAllowedObject, Mask: RightWriteProp, ObjectType: GUIDAttrMember, SID: Everyone}, []Right{WriteMember}},
		{ACE{Type: AccessAllowedObject, Mask: RightSelf, ObjectType: GUIDAttrMember, SID: Everyone}, []Right{AddSelf}},
		{ACE{Type: AccessAllowedObject, Mask: RightControlAccess, ObjectType: GUIDForceChangePassword, SID: Everyone}, []Right{ForceChangePassword}},
		{ACE{Type: AccessAllowedObject, Mask: RightWriteProp, ObjectType: "bf967953-0de6-11d0-a285-00aa003049e2", SID: Everyone}, nil},
		{ACE{Type: AccessAllowed, Flags: InheritOnly | ContainerInherit, Mask: FullControl, SID: Everyone}, nil},
		{ACE{Type: AccessDenied, Mask: FullControl, SID: Everyone}, nil},
		{ACE{Type: AccessAllowed, Mask: RightControlAccess, SID: Everyone}, []Right{AllExtendedRights}},
	}
	for i, c := range cases {
		if got := Dangerous(c.ace); !reflect.DeepEqual(got, c.want) {
			t.Errorf("case %d: got %v want %v", i, got, c.want)
		}
	}
}

func TestReplication(t *testing.T) {
	a := ACE{Type: AccessAllowedObject, Mask: RightControlAccess, ObjectType: GUIDReplGetChangesAll}
	if g, all := Replication(a); g || !all {
		t.Fatal("GetChangesAll")
	}
	if g, all := Replication(ACE{Type: AccessAllowed, Mask: RightControlAccess}); !g || !all {
		t.Fatal("AllExtendedRights")
	}
	if g, all := Replication(ACE{Type: AccessAllowed, Mask: RightReadProp}); g || all {
		t.Fatal("read")
	}
}
