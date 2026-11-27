// Package dirindex indexes a snapshot: objects by DN and SID, recursive
// group membership (including primary groups and foreign security
// principals) and the privileged groups of the domain.
package dirindex

import (
	"sort"
	"strings"

	"github.com/maxb1906/trousseau/internal/model"
	"github.com/maxb1906/trousseau/internal/secdesc"
)

// Kind of principal.
const (
	KindUser     = "user"
	KindComputer = "computer"
	KindGroup    = "group"
	KindFSP      = "foreign"
)

// Principal is an indexed security principal.
type Principal struct {
	DN      string
	SID     string
	SAM     string
	Kind    string
	Enabled bool
	User    *model.User
	Comp    *model.Computer
	Group   *model.Group
}

// Name returns the best display name of the principal.
func (p *Principal) Name() string {
	if p.SAM != "" {
		return p.SAM
	}
	return model.CN(p.DN)
}

// Index is built once per snapshot.
type Index struct {
	Snap      *model.Snapshot
	DomainSID secdesc.SID
	byDN      map[string]*Principal
	bySID     map[string]*Principal
	// memberOf: member DN → group DNs (direct, from group.member).
	memberOf map[string][]string
	// members: group DN → member DNs (direct).
	members map[string][]string
	// primary: group SID → account DNs whose primaryGroupID points to it.
	primary   map[string][]string
	ous       map[string]*model.OU
	gpos      map[string]*model.GPO // upper GUID
	privCache map[string]bool
}

// New indexes s.
func New(s *model.Snapshot) *Index {
	ix := &Index{Snap: s, DomainSID: secdesc.SID(s.Domain.SID),
		byDN: map[string]*Principal{}, bySID: map[string]*Principal{}, memberOf: map[string][]string{},
		members: map[string][]string{}, primary: map[string][]string{}, ous: map[string]*model.OU{}, gpos: map[string]*model.GPO{}}
	add := func(p *Principal) {
		ix.byDN[model.NormDN(p.DN)] = p
		if p.SID != "" {
			ix.bySID[p.SID] = p
		}
	}
	for _, u := range s.Users {
		add(&Principal{DN: u.DN, SID: u.SID, SAM: u.SAM, Kind: KindUser, Enabled: u.Enabled(), User: u})
		ix.addPrimary(u.PrimaryGroupID, u.DN)
	}
	for _, c := range s.Computers {
		add(&Principal{DN: c.DN, SID: c.SID, SAM: c.SAM, Kind: KindComputer, Enabled: c.Enabled(), Comp: c})
		ix.addPrimary(c.PrimaryGroupID, c.DN)
	}
	for _, g := range s.Groups {
		add(&Principal{DN: g.DN, SID: g.SID, SAM: g.SAM, Kind: KindGroup, Enabled: true, Group: g})
	}
	for _, g := range s.Groups {
		gk := model.NormDN(g.DN)
		for _, m := range g.Members {
			mk := model.NormDN(m)
			ix.members[gk] = append(ix.members[gk], mk)
			ix.memberOf[mk] = append(ix.memberOf[mk], gk)
			if _, ok := ix.byDN[mk]; !ok && strings.Contains(mk, "cn=foreignsecurityprincipals") {
				sid := strings.ToUpper(model.CN(m)[:1]) + model.CN(m)[1:]
				p := &Principal{DN: m, SID: sid, Kind: KindFSP, Enabled: true}
				ix.byDN[mk] = p
				if _, ok := ix.bySID[sid]; !ok {
					ix.bySID[sid] = p
				}
			}
		}
	}
	for _, o := range s.OUs {
		ix.ous[model.NormDN(o.DN)] = o
	}
	for _, g := range s.GPOs {
		ix.gpos[strings.ToUpper(g.GUID)] = g
	}
	return ix
}

func (ix *Index) addPrimary(rid int, dn string) {
	if rid == 0 || ix.DomainSID == "" {
		return
	}
	sid := string(ix.DomainSID) + "-" + itoa(rid)
	ix.primary[sid] = append(ix.primary[sid], model.NormDN(dn))
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b [20]byte
	i := len(b)
	neg := n < 0
	if neg {
		n = -n
	}
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	if neg {
		i--
		b[i] = '-'
	}
	return string(b[i:])
}

// ByDN finds a principal by DN.
func (ix *Index) ByDN(dn string) *Principal { return ix.byDN[model.NormDN(dn)] }

// BySID finds a principal by SID.
func (ix *Index) BySID(sid string) *Principal { return ix.bySID[sid] }

// OU returns the OU with this DN.
func (ix *Index) OU(dn string) *model.OU { return ix.ous[model.NormDN(dn)] }

// GPO returns the GPO with this GUID ("{…}", case-insensitive).
func (ix *Index) GPO(guid string) *model.GPO {
	g := strings.ToUpper(guid)
	if !strings.HasPrefix(g, "{") {
		g = "{" + g + "}"
	}
	return ix.gpos[g]
}

// DomainRID returns the domain SID with rid appended.
func (ix *Index) DomainRID(rid int) string {
	if ix.DomainSID == "" {
		return ""
	}
	return string(ix.DomainSID) + "-" + itoa(rid)
}

// GroupByRID returns the domain group with this RID.
func (ix *Index) GroupByRID(rid int) *Principal { return ix.bySID[ix.DomainRID(rid)] }

// GroupBySAM returns a group by sAMAccountName (case-insensitive).
func (ix *Index) GroupBySAM(sam string) *Principal {
	for _, g := range ix.Snap.Groups {
		if strings.EqualFold(g.SAM, sam) {
			return ix.byDN[model.NormDN(g.DN)]
		}
	}
	return nil
}

// GroupsOf returns the DNs of all groups dn belongs to, recursively,
// including its primary group.
func (ix *Index) GroupsOf(dn string) []string {
	start := model.NormDN(dn)
	seen := map[string]bool{}
	var queue []string
	push := func(g string) {
		if !seen[g] {
			seen[g] = true
			queue = append(queue, g)
		}
	}
	for _, g := range ix.memberOf[start] {
		push(g)
	}
	if p := ix.byDN[start]; p != nil {
		pg := 0
		if p.User != nil {
			pg = p.User.PrimaryGroupID
		} else if p.Comp != nil {
			pg = p.Comp.PrimaryGroupID
		}
		if g := ix.GroupByRID(pg); g != nil && pg != 0 {
			push(model.NormDN(g.DN))
		}
	}
	for i := 0; i < len(queue); i++ {
		for _, g := range ix.memberOf[queue[i]] {
			push(g)
		}
	}
	sort.Strings(queue)
	return queue
}

// SIDsOf returns the token-like SID set of a principal: its own SID, its
// groups' SIDs, Everyone and Authenticated Users.
func (ix *Index) SIDsOf(dn string) map[string]bool {
	set := map[string]bool{string(secdesc.Everyone): true, string(secdesc.AuthenticatedUsers): true}
	if p := ix.ByDN(dn); p != nil && p.SID != "" {
		set[p.SID] = true
		if p.Comp != nil && p.Comp.IsDC() {
			set[string(secdesc.EnterpriseDCs)] = true
		}
	}
	for _, g := range ix.GroupsOf(dn) {
		if p := ix.byDN[g]; p != nil && p.SID != "" {
			set[p.SID] = true
		}
	}
	return set
}

// Member is a member of a group found by recursive expansion.
type Member struct {
	*Principal
	// Via is the chain of nested groups between the group and the member
	// (empty for direct members).
	Via []string
}

// MembersOf expands a group recursively: users, computers and foreign
// principals (groups are traversed, not returned).
func (ix *Index) MembersOf(groupDN string) []Member {
	root := model.NormDN(groupDN)
	seen := map[string]bool{root: true}
	var out []Member
	type item struct {
		dn  string
		via []string
	}
	queue := []item{{root, nil}}
	for i := 0; i < len(queue); i++ {
		cur := queue[i]
		children := append([]string(nil), ix.members[cur.dn]...)
		if g := ix.byDN[cur.dn]; g != nil && g.SID != "" {
			children = append(children, ix.primary[g.SID]...)
		}
		for _, m := range children {
			if seen[m] {
				continue
			}
			seen[m] = true
			p := ix.byDN[m]
			if p == nil {
				p = &Principal{DN: m, Kind: "unknown", Enabled: true}
			}
			if p.Kind == KindGroup {
				via := append(append([]string(nil), cur.via...), p.Name())
				queue = append(queue, item{m, via})
				continue
			}
			out = append(out, Member{Principal: p, Via: cur.via})
		}
	}
	sort.Slice(out, func(i, j int) bool { return strings.ToLower(out[i].Name()) < strings.ToLower(out[j].Name()) })
	return out
}

// PrivilegedGroup is one of the groups of PRIV-008.
type PrivilegedGroup struct {
	Principal *Principal
	Label     string
	Tier0     bool // full control of the domain
}

// PrivilegedGroups returns the privileged groups present in the snapshot.
func (ix *Index) PrivilegedGroups() []PrivilegedGroup {
	type def struct {
		sid, sam, label string
		tier0           bool
	}
	defs := []def{
		{ix.DomainRID(secdesc.RIDDomainAdmins), "", "Domain Admins", true},
		{ix.DomainRID(secdesc.RIDEnterpriseAdmins), "", "Enterprise Admins", true},
		{ix.DomainRID(secdesc.RIDSchemaAdmins), "", "Schema Admins", true},
		{string(secdesc.BuiltinAdmins), "", "Administrators", true},
		{string(secdesc.AccountOperators), "", "Account Operators", false},
		{string(secdesc.BackupOperators), "", "Backup Operators", false},
		{string(secdesc.ServerOperators), "", "Server Operators", false},
		{string(secdesc.PrintOperators), "", "Print Operators", false},
		{"", "DnsAdmins", "DnsAdmins", false},
		{ix.DomainRID(secdesc.RIDGPCreatorOwners), "", "Group Policy Creator Owners", false},
	}
	var out []PrivilegedGroup
	seen := map[string]bool{}
	for _, d := range defs {
		var p *Principal
		if d.sid != "" {
			p = ix.BySID(d.sid)
		}
		if p == nil && d.sam != "" {
			p = ix.GroupBySAM(d.sam)
		}
		if p == nil || p.Kind != KindGroup || seen[p.DN] {
			continue
		}
		seen[p.DN] = true
		out = append(out, PrivilegedGroup{Principal: p, Label: d.label, Tier0: d.tier0})
	}
	// Enterprise Admins of another (root) domain: matched by name.
	if ix.BySID(ix.DomainRID(secdesc.RIDEnterpriseAdmins)) == nil {
		if p := ix.GroupBySAM("Enterprise Admins"); p != nil && !seen[p.DN] {
			out = append(out, PrivilegedGroup{Principal: p, Label: "Enterprise Admins", Tier0: true})
		}
	}
	return out
}

// IsPrivileged reports whether the account (DN) is a recursive member of a
// privileged group, or has adminCount=1.
func (ix *Index) IsPrivileged(dn string) bool {
	if ix.privCache == nil {
		ix.privCache = map[string]bool{}
		for _, g := range ix.PrivilegedGroups() {
			for _, m := range ix.MembersOf(g.Principal.DN) {
				ix.privCache[model.NormDN(m.DN)] = true
			}
		}
	}
	if ix.privCache[model.NormDN(dn)] {
		return true
	}
	if p := ix.ByDN(dn); p != nil {
		if p.User != nil && p.User.AdminCount == 1 {
			return true
		}
	}
	return false
}

// IsTier0Member reports membership (recursive) of Domain/Enterprise/Schema Admins or Administrators.
func (ix *Index) IsTier0Member(dn string) bool {
	for _, g := range ix.PrivilegedGroups() {
		if !g.Tier0 {
			continue
		}
		for _, m := range ix.MembersOf(g.Principal.DN) {
			if model.SameDN(m.DN, dn) {
				return true
			}
		}
	}
	return false
}

// Name resolves a SID to a readable name in lang.
func (ix *Index) Name(sid string, lang string) string {
	if n := secdesc.WellKnownName(secdesc.SID(sid), lang); n != "" {
		return n
	}
	if p := ix.BySID(sid); p != nil && p.Kind != KindFSP {
		if ix.Snap.Domain.NetBIOS != "" {
			return ix.Snap.Domain.NetBIOS + `\` + p.Name()
		}
		return p.Name()
	}
	return sid
}

// GUIDName names a schema or extended-right GUID.
func (ix *Index) GUIDName(guid string) string {
	g := strings.ToLower(guid)
	if n := ix.Snap.ExtendedRights[g]; n != "" {
		return n
	}
	if n := ix.Snap.SchemaGUIDs[g]; n != "" {
		return n
	}
	if n := secdesc.KnownGUIDs[g]; n != "" {
		return n
	}
	return guid
}

// Broad reports whether sid designates a large population: Everyone,
// Authenticated Users, Anonymous, Users, Domain Users, Domain Computers, Guests.
func (ix *Index) Broad(sid string) bool {
	switch secdesc.SID(sid) {
	case secdesc.Everyone, secdesc.AuthenticatedUsers, secdesc.Anonymous, secdesc.BuiltinUsers, secdesc.BuiltinGuests:
		return true
	}
	if ix.DomainSID != "" && secdesc.SID(sid).Domain() == ix.DomainSID {
		switch secdesc.SID(sid).RID() {
		case secdesc.RIDDomainUsers, secdesc.RIDDomainComputers, secdesc.RIDDomainGuests:
			return true
		}
	}
	return false
}

// AdminSID reports whether sid is an expected administrative principal.
func (ix *Index) AdminSID(sid string) bool {
	switch secdesc.SID(sid) {
	case secdesc.LocalSystem, secdesc.BuiltinAdmins, secdesc.EnterpriseDCs, secdesc.CreatorOwner, secdesc.Self:
		return true
	}
	s := secdesc.SID(sid)
	switch s.RID() {
	case secdesc.RIDDomainAdmins, secdesc.RIDEnterpriseAdmins, secdesc.RIDSchemaAdmins, secdesc.RIDDomainControllers,
		secdesc.RIDKeyAdmins, secdesc.RIDEntKeyAdmins, secdesc.RIDReadOnlyDCs, secdesc.RIDEntReadOnlyDCs, secdesc.RIDAdministrator:
		return strings.HasPrefix(sid, "S-1-5-21-")
	}
	return false
}
