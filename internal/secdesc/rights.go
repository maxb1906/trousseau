package secdesc

import "strings"

// Access mask bits used by Active Directory (MS-ADTS 5.1.3.2).
const (
	RightCreateChild   uint32 = 0x00000001
	RightDeleteChild   uint32 = 0x00000002
	RightListChildren  uint32 = 0x00000004
	RightSelf          uint32 = 0x00000008 // validated write
	RightReadProp      uint32 = 0x00000010
	RightWriteProp     uint32 = 0x00000020
	RightDeleteTree    uint32 = 0x00000040
	RightListObject    uint32 = 0x00000080
	RightControlAccess uint32 = 0x00000100 // extended right
	RightDelete        uint32 = 0x00010000
	RightReadControl   uint32 = 0x00020000
	RightWriteDACL     uint32 = 0x00040000
	RightWriteOwner    uint32 = 0x00080000
	RightGenericAll    uint32 = 0x10000000
	RightGenericExec   uint32 = 0x20000000
	RightGenericWrite  uint32 = 0x40000000
	RightGenericRead   uint32 = 0x80000000

	// FullControl is GenericAll as stored once mapped by AD.
	FullControl uint32 = 0x000F01FF
)

// Well-known schema and extended-right GUIDs. They are stable across forests;
// the collector also reads CN=Schema and CN=Extended-Rights to name the others.
const (
	GUIDReplGetChanges         = "1131f6aa-9c07-11d1-f79f-00c04fc2dcd2"
	GUIDReplGetChangesAll      = "1131f6ad-9c07-11d1-f79f-00c04fc2dcd2"
	GUIDReplGetChangesFiltered = "89e95b76-444d-4c62-991a-0facbeda640c"
	GUIDForceChangePassword    = "00299570-246d-11d0-a768-00aa006e0529"
	GUIDApplyGroupPolicy       = "edacfd8f-ffb3-11d1-b41d-00a0c968f939"
	GUIDAttrMember             = "bf9679c0-0de6-11d0-a285-00aa003049e2" // member attribute / Self-Membership
	GUIDAttrGPLink             = "f30e3bbe-9ff0-11d1-b603-0000f80367c1"
	GUIDAttrGPOptions          = "f30e3bbf-9ff0-11d1-b603-0000f80367c1"
	GUIDAttrSPN                = "f3a64788-5306-11d1-a9c5-0000f80367c1"
	GUIDAttrAllowedToAct       = "3f78c3e5-f79a-46bd-a0b8-9d18116ddc79"
	GUIDAttrKeyCredentialLink  = "5b47d60f-6090-40b2-9f37-2a4de88f3063"
	GUIDAttrScriptPath         = "bf9679a8-0de6-11d0-a285-00aa003049e2"
	GUIDAttrGPCFileSysPath     = "f30e3bc1-9ff0-11d1-b603-0000f80367c1"
	GUIDValidatedSPN           = "f3a64788-5306-11d1-a9c5-0000f80367c1"
	GUIDUserAccountRestriction = "4c164200-20c0-11d0-a768-00aa003049e2" // property set
	GUIDClassUser              = "bf967aba-0de6-11d0-a285-00aa003049e2"
	GUIDClassGroup             = "bf967a9c-0de6-11d0-a285-00aa003049e2"
	GUIDClassComputer          = "bf967a86-0de6-11d0-a285-00aa003049e2"
)

// KnownGUIDs names the GUIDs above, used when the schema could not be read.
var KnownGUIDs = map[string]string{
	GUIDReplGetChanges:         "DS-Replication-Get-Changes",
	GUIDReplGetChangesAll:      "DS-Replication-Get-Changes-All",
	GUIDReplGetChangesFiltered: "DS-Replication-Get-Changes-In-Filtered-Set",
	GUIDForceChangePassword:    "User-Force-Change-Password",
	GUIDApplyGroupPolicy:       "Apply-Group-Policy",
	GUIDAttrMember:             "member",
	GUIDAttrGPLink:             "gPLink",
	GUIDAttrGPOptions:          "gPOptions",
	GUIDAttrSPN:                "servicePrincipalName",
	GUIDAttrAllowedToAct:       "msDS-AllowedToActOnBehalfOfOtherIdentity",
	GUIDAttrKeyCredentialLink:  "msDS-KeyCredentialLink",
	GUIDAttrScriptPath:         "scriptPath",
	GUIDAttrGPCFileSysPath:     "gPCFileSysPath",
	GUIDUserAccountRestriction: "User-Account-Restrictions",
	GUIDClassUser:              "user",
	GUIDClassGroup:             "group",
	GUIDClassComputer:          "computer",
}

// Right is a dangerous capability granted by an ACE.
type Right string

const (
	GenericAll          Right = "GenericAll"
	GenericWrite        Right = "GenericWrite"
	WriteDACL           Right = "WriteDacl"
	WriteOwner          Right = "WriteOwner"
	AllExtendedRights   Right = "AllExtendedRights"
	ForceChangePassword Right = "ForceChangePassword"
	WriteMember         Right = "WriteProperty(member)"
	AddSelf             Right = "Self(member)"
	WriteGPLink         Right = "WriteProperty(gPLink)"
	WriteSPN            Right = "WriteProperty(servicePrincipalName)"
	WriteRBCD           Right = "WriteProperty(msDS-AllowedToActOnBehalfOfOtherIdentity)"
	WriteKeyCredential  Right = "WriteProperty(msDS-KeyCredentialLink)"
	CreateChild         Right = "CreateChild"
	DCSyncGetChanges    Right = "DS-Replication-Get-Changes"
	DCSyncGetChangesAll Right = "DS-Replication-Get-Changes-All"
)

// Dangerous lists the dangerous rights an allow ACE grants on the object
// it is set on (inherit-only ACEs grant nothing here). Object ACEs restricted
// to an unrelated attribute or right yield nothing.
func Dangerous(a ACE) []Right {
	if !a.Allow() || !a.Effective() {
		return nil
	}
	m := a.Mask
	if m&RightGenericAll != 0 || m&FullControl == FullControl {
		return []Right{GenericAll}
	}
	var out []Right
	if m&RightWriteDACL != 0 {
		out = append(out, WriteDACL)
	}
	if m&RightWriteOwner != 0 {
		out = append(out, WriteOwner)
	}
	ot := strings.ToLower(a.ObjectType)
	if m&RightGenericWrite != 0 || (m&RightWriteProp != 0 && ot == "") {
		out = append(out, GenericWrite)
	} else if m&RightWriteProp != 0 {
		switch ot {
		case GUIDAttrMember:
			out = append(out, WriteMember)
		case GUIDAttrGPLink:
			out = append(out, WriteGPLink)
		case GUIDAttrSPN:
			out = append(out, WriteSPN)
		case GUIDAttrAllowedToAct:
			out = append(out, WriteRBCD)
		case GUIDAttrKeyCredentialLink:
			out = append(out, WriteKeyCredential)
		case GUIDAttrGPCFileSysPath:
			out = append(out, GenericWrite)
		}
	}
	if m&RightSelf != 0 && ot == GUIDAttrMember {
		out = append(out, AddSelf)
	}
	if m&RightControlAccess != 0 {
		switch ot {
		case "":
			out = append(out, AllExtendedRights)
		case GUIDForceChangePassword:
			out = append(out, ForceChangePassword)
		case GUIDReplGetChanges:
			out = append(out, DCSyncGetChanges)
		case GUIDReplGetChangesAll:
			out = append(out, DCSyncGetChangesAll)
		}
	}
	if m&RightCreateChild != 0 && ot == "" {
		out = append(out, CreateChild)
	}
	return out
}

// Modify reports whether the rights allow changing the object (used for GPOs).
func Modify(rs []Right) bool {
	for _, r := range rs {
		switch r {
		case GenericAll, GenericWrite, WriteDACL, WriteOwner:
			return true
		}
	}
	return false
}

// Replication returns which replication rights an ACE grants on the domain
// root (GenericAll and AllExtendedRights include both).
func Replication(a ACE) (getChanges, getChangesAll bool) {
	if !a.Allow() || !a.Effective() {
		return false, false
	}
	if a.Mask&RightGenericAll != 0 || a.Mask&FullControl == FullControl {
		return true, true
	}
	if a.Mask&RightControlAccess == 0 {
		return false, false
	}
	switch strings.ToLower(a.ObjectType) {
	case "":
		return true, true
	case GUIDReplGetChanges:
		return true, false
	case GUIDReplGetChangesAll:
		return false, true
	}
	return false, false
}
