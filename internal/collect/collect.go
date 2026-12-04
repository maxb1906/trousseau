// Package collect builds a model.Snapshot from a read-only directory
// connection and the SYSVOL/NETLOGON shares. It only uses ldapx.Directory
// (search) and fs.FS (read), so it is tested on Linux with fakes.
package collect

import (
	"context"
	"fmt"
	"io/fs"
	"path"
	"strings"
	"time"

	"github.com/maxb1906/trousseau/internal/ldapx"
	"github.com/maxb1906/trousseau/internal/model"
	"github.com/maxb1906/trousseau/internal/secdesc"
	"github.com/maxb1906/trousseau/internal/sysvol"
)

// Options of a collection.
type Options struct {
	// OpenShare returns a read-only FS for a UNC share root (\\domain\SYSVOL).
	// Nil disables the SYSVOL and NETLOGON scan.
	OpenShare func(uncRoot string) (fs.FS, error)
	// ReadACL returns the NTFS SD of a UNC path; nil when unsupported.
	ReadACL func(uncPath string) ([]byte, error)
	// Progress is called at each step.
	Progress func(step string, index, total int)
	// SkipSchema skips the schema GUID table (faster; GUIDs then shown raw).
	SkipSchema bool
}

// Steps in order, for progress reporting.
var Steps = []string{"rootdse", "domain", "users", "computers", "groups", "ous", "gpos", "sysvol", "netlogon", "trusts", "psos", "config", "pki"}

type collector struct {
	ctx  context.Context
	dir  ldapx.Directory
	opt  Options
	snap *model.Snapshot
	step int
}

func (c *collector) progress(step string) {
	c.step++
	if c.opt.Progress != nil {
		c.opt.Progress(step, c.step, len(Steps))
	}
}

func (c *collector) search(r ldapx.Request) ([]*ldapx.Entry, error) {
	return c.dir.Search(c.ctx, r)
}

// Run collects the snapshot. Source is filled by the caller.
func Run(ctx context.Context, dir ldapx.Directory, opt Options) (*model.Snapshot, error) {
	start := time.Now()
	c := &collector{ctx: ctx, dir: dir, opt: opt, snap: &model.Snapshot{
		Schema: model.SnapshotSchema, Tool: "trousseau", CollectedAt: start.UTC(),
	}}
	steps := []func() error{c.rootDSE, c.domain, c.users, c.computers, c.groups, c.ous, c.gpos, c.sysvol, c.netlogon, c.trusts, c.psos, c.config, c.pki}
	for i, f := range steps {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if err := f(); err != nil {
			return nil, fmt.Errorf("%s: %w", Steps[i], err)
		}
		c.progress(Steps[i])
	}
	c.snap.DurationMS = time.Since(start).Milliseconds()
	return c.snap, nil
}

func (c *collector) rootDSE() error {
	es, err := c.search(ldapx.Request{Base: "", Scope: ldapx.ScopeBase, Filter: "(objectClass=*)", Attrs: []string{
		"defaultNamingContext", "configurationNamingContext", "schemaNamingContext", "rootDomainNamingContext",
		"dnsHostName", "domainFunctionality", "forestFunctionality", "domainControllerFunctionality",
	}})
	if err != nil {
		return err
	}
	if len(es) == 0 || es[0].Str("defaultNamingContext") == "" {
		return fmt.Errorf("rootDSE unreadable")
	}
	e := es[0]
	c.snap.RootDSE = model.RootDSE{
		DefaultNamingContext:       e.Str("defaultNamingContext"),
		ConfigurationNamingContext: e.Str("configurationNamingContext"),
		SchemaNamingContext:        e.Str("schemaNamingContext"),
		RootDomainNamingContext:    e.Str("rootDomainNamingContext"),
		DNSHostName:                e.Str("dnsHostName"),
		DomainFunctionality:        e.IntOr("domainFunctionality", -1),
		ForestFunctionality:        e.IntOr("forestFunctionality", -1),
		DCFunctionality:            e.IntOr("domainControllerFunctionality", -1),
	}
	return nil
}

func intPtr(e *ldapx.Entry, name string) *int {
	if n, ok := e.Int(name); ok {
		return &n
	}
	return nil
}

func int64Ptr(e *ldapx.Entry, name string) *int64 {
	if n, ok := e.Int64(name); ok {
		return &n
	}
	return nil
}

func (c *collector) domain() error {
	nc := c.snap.RootDSE.DefaultNamingContext
	es, err := c.search(ldapx.Request{Base: nc, Scope: ldapx.ScopeBase, Filter: "(objectClass=*)", SD: true, Attrs: []string{
		"objectSid", "ms-DS-MachineAccountQuota", "minPwdLength", "pwdHistoryLength", "lockoutThreshold", "pwdProperties",
		"maxPwdAge", "minPwdAge", "lockoutDuration", "lockOutObservationWindow", "gPLink", "gPOptions", "msDS-Behavior-Version",
		"whenCreated",
	}})
	if err != nil {
		return err
	}
	if len(es) == 0 {
		return fmt.Errorf("domain root %s not readable", nc)
	}
	e := es[0]
	d := &c.snap.Domain
	d.Object = object(e)
	d.DNSName = dnsFromDN(nc)
	d.MachineAccountQuota = intPtr(e, "ms-DS-MachineAccountQuota")
	d.MinPwdLength = intPtr(e, "minPwdLength")
	d.PwdHistoryLength = intPtr(e, "pwdHistoryLength")
	d.LockoutThreshold = intPtr(e, "lockoutThreshold")
	d.PwdProperties = intPtr(e, "pwdProperties")
	d.MaxPwdAge = int64Ptr(e, "maxPwdAge")
	d.MinPwdAge = int64Ptr(e, "minPwdAge")
	d.LockoutDuration = int64Ptr(e, "lockoutDuration")
	d.LockoutWindow = int64Ptr(e, "lockOutObservationWindow")
	d.GPLink = e.Str("gPLink")
	d.GPOptions = e.IntOr("gPOptions", 0)
	d.FunctionalLevel = e.IntOr("msDS-Behavior-Version", c.snap.RootDSE.DomainFunctionality)
	if len(d.SD) == 0 {
		c.snap.AddGap(model.GapSD, "nTSecurityDescriptor of the domain root not returned")
	}
	// NetBIOS name from the crossRef.
	if cfg := c.snap.RootDSE.ConfigurationNamingContext; cfg != "" {
		cr, err := c.search(ldapx.Request{Base: "CN=Partitions," + cfg, Scope: ldapx.ScopeOne,
			Filter: "(&(objectClass=crossRef)(nCName=" + escapeFilter(nc) + "))", Attrs: []string{"nETBIOSName", "dnsRoot"}})
		if err == nil && len(cr) > 0 {
			d.NetBIOS = cr[0].Str("nETBIOSName")
			if r := cr[0].Str("dnsRoot"); r != "" {
				d.DNSName = strings.ToLower(r)
			}
		}
	}
	return nil
}

func object(e *ldapx.Entry) model.Object {
	o := model.Object{DN: e.DN, WhenCreated: e.GeneralizedTime("whenCreated"), WhenChanged: e.GeneralizedTime("whenChanged")}
	if b := e.Bytes("objectSid"); b != nil {
		o.SID = secdesc.SIDString(b)
	}
	if b := e.Bytes("nTSecurityDescriptor"); len(b) > 0 {
		o.SD = b
	}
	return o
}

func fileTime(e *ldapx.Entry, name string) *time.Time {
	if v, ok := e.Int64(name); ok {
		return model.FileTime(v)
	}
	return nil
}

var accountAttrs = []string{
	"sAMAccountName", "objectSid", "userAccountControl", "adminCount", "primaryGroupID", "pwdLastSet",
	"lastLogonTimestamp", "servicePrincipalName", "msDS-AllowedToDelegateTo",
	"msDS-AllowedToActOnBehalfOfOtherIdentity", "sIDHistory", "memberOf", "description", "whenCreated",
}

func account(e *ldapx.Entry) model.Account {
	a := model.Account{
		Object:              object(e),
		SAM:                 e.Str("sAMAccountName"),
		UAC:                 e.IntOr("userAccountControl", 0),
		AdminCount:          e.IntOr("adminCount", 0),
		PrimaryGroupID:      e.IntOr("primaryGroupID", 0),
		PwdLastSet:          fileTime(e, "pwdLastSet"),
		LastLogon:           fileTime(e, "lastLogonTimestamp"),
		SPNs:                e.Strs("servicePrincipalName"),
		AllowedToDelegateTo: e.Strs("msDS-AllowedToDelegateTo"),
		RBCD:                e.Bytes("msDS-AllowedToActOnBehalfOfOtherIdentity"),
		MemberOf:            e.Strs("memberOf"),
		Description:         e.Str("description"),
	}
	for _, b := range e.AllBytes("sIDHistory") {
		if s := secdesc.SIDString(b); s != "" {
			a.SIDHistory = append(a.SIDHistory, s)
		}
	}
	return a
}

func (c *collector) users() error {
	es, err := c.search(ldapx.Request{Base: c.snap.RootDSE.DefaultNamingContext, Scope: ldapx.ScopeSub,
		Filter: "(&(objectCategory=person)(objectClass=user))",
		Attrs: append(append([]string(nil), accountAttrs...), "userPrincipalName", "displayName", "mS-DS-ConsistencyGuid",
			"userWorkstations", "msDS-AssignedAuthNPolicySilo")})
	if err != nil {
		return err
	}
	for _, e := range es {
		c.snap.Users = append(c.snap.Users, &model.User{
			Account: account(e), UPN: e.Str("userPrincipalName"), DisplayName: e.Str("displayName"),
			SyncAnchor: e.Has("mS-DS-ConsistencyGuid"), Workstations: e.Str("userWorkstations"),
			Silo: e.Str("msDS-AssignedAuthNPolicySilo"),
		})
	}
	return nil
}

func (c *collector) computers() error {
	// LAPS: only the expiration attributes are requested. The password
	// attributes are refused by ldapx.CheckAttrs anyway.
	es, err := c.search(ldapx.Request{Base: c.snap.RootDSE.DefaultNamingContext, Scope: ldapx.ScopeSub,
		Filter: "(objectCategory=computer)",
		Attrs: append(append([]string(nil), accountAttrs...), "dNSHostName", "operatingSystem", "operatingSystemVersion",
			"ms-Mcs-AdmPwdExpirationTime", "msLAPS-PasswordExpirationTime")})
	if err != nil {
		return err
	}
	for _, e := range es {
		pc := &model.Computer{
			Account: account(e), DNSHostName: e.Str("dNSHostName"),
			OS: e.Str("operatingSystem"), OSVersion: e.Str("operatingSystemVersion"),
			LAPSLegacy:  e.Has("ms-Mcs-AdmPwdExpirationTime"),
			LAPSWindows: e.Has("msLAPS-PasswordExpirationTime"),
		}
		if pc.LAPSWindows {
			pc.LAPSExpiry = fileTime(e, "msLAPS-PasswordExpirationTime")
		} else if pc.LAPSLegacy {
			pc.LAPSExpiry = fileTime(e, "ms-Mcs-AdmPwdExpirationTime")
		}
		c.snap.Computers = append(c.snap.Computers, pc)
	}
	// Seamless SSO account: its descriptor is needed for HYB-005.
	for _, pc := range c.snap.Computers {
		if strings.EqualFold(pc.SAM, "AZUREADSSOACC$") {
			if es, err := c.search(ldapx.Request{Base: pc.DN, Scope: ldapx.ScopeBase, Filter: "(objectClass=*)",
				Attrs: []string{"objectSid"}, SD: true}); err == nil && len(es) > 0 {
				pc.SD = es[0].Bytes("nTSecurityDescriptor")
			}
		}
	}
	return nil
}

func (c *collector) groups() error {
	es, err := c.search(ldapx.Request{Base: c.snap.RootDSE.DefaultNamingContext, Scope: ldapx.ScopeSub, SD: true,
		Filter: "(objectClass=group)",
		Attrs:  []string{"sAMAccountName", "objectSid", "groupType", "adminCount", "member", "description", "whenCreated"}})
	if err != nil {
		return err
	}
	noSD := 0
	for _, e := range es {
		g := &model.Group{Object: object(e), SAM: e.Str("sAMAccountName"), GroupType: e.IntOr("groupType", 0),
			AdminCount: e.IntOr("adminCount", 0), Members: e.Strs("member"), Description: e.Str("description")}
		if len(g.SD) == 0 {
			noSD++
		}
		c.snap.Groups = append(c.snap.Groups, g)
	}
	if noSD > 0 && noSD == len(es) {
		c.snap.AddGap(model.GapSD, "group security descriptors not returned")
	}
	return nil
}

func (c *collector) ous() error {
	nc := c.snap.RootDSE.DefaultNamingContext
	es, err := c.search(ldapx.Request{Base: nc, Scope: ldapx.ScopeSub, SD: true,
		Filter: "(|(objectClass=organizationalUnit)(gPLink=*))",
		Attrs:  []string{"name", "gPLink", "gPOptions", "whenCreated"}})
	if err != nil {
		return err
	}
	for _, e := range es {
		if model.SameDN(e.DN, nc) {
			continue // the domain root is kept in Domain
		}
		c.snap.OUs = append(c.snap.OUs, &model.OU{Object: object(e), Name: e.Str("name"),
			GPLink: e.Str("gPLink"), GPOptions: e.IntOr("gPOptions", 0)})
	}
	return nil
}

func (c *collector) gpos() error {
	es, err := c.search(ldapx.Request{Base: "CN=Policies,CN=System," + c.snap.RootDSE.DefaultNamingContext,
		Scope: ldapx.ScopeOne, SD: true, Filter: "(objectClass=groupPolicyContainer)",
		Attrs: []string{"cn", "displayName", "gPCFileSysPath", "versionNumber", "flags", "gPCWQLFilter",
			"gPCMachineExtensionNames", "gPCUserExtensionNames", "whenCreated", "whenChanged"}})
	if err != nil {
		return err
	}
	for _, e := range es {
		c.snap.GPOs = append(c.snap.GPOs, &model.GPO{Object: object(e), GUID: strings.ToUpper(e.Str("cn")),
			DisplayName: e.Str("displayName"), FileSysPath: e.Str("gPCFileSysPath"),
			VersionNumber: e.IntOr("versionNumber", 0), Flags: e.IntOr("flags", 0), WMIFilter: e.Str("gPCWQLFilter"),
			MachineExtensions: e.Str("gPCMachineExtensionNames"), UserExtensions: e.Str("gPCUserExtensionNames")})
	}
	return nil
}

// SplitUNC splits "\\server\share\a\b" into ("\\server\share", "a/b").
func SplitUNC(p string) (root, rel string, ok bool) {
	p = strings.ReplaceAll(p, "/", `\`)
	if !strings.HasPrefix(p, `\\`) {
		return "", "", false
	}
	parts := strings.SplitN(p[2:], `\`, 3)
	if len(parts) < 2 || parts[0] == "" || parts[1] == "" {
		return "", "", false
	}
	root = `\\` + parts[0] + `\` + parts[1]
	if len(parts) == 3 {
		rel = strings.Trim(strings.ReplaceAll(parts[2], `\`, "/"), "/")
	}
	if rel == "" {
		rel = "."
	}
	return root, rel, true
}

func (c *collector) aclFor(root string) sysvol.ACLReader {
	if c.opt.ReadACL == nil {
		return nil
	}
	return func(name string) ([]byte, error) {
		if name == "." {
			return c.opt.ReadACL(root)
		}
		return c.opt.ReadACL(root + `\` + strings.ReplaceAll(name, "/", `\`))
	}
}

func (c *collector) sysvol() error {
	if c.opt.OpenShare == nil {
		c.snap.AddGap(model.GapSysvol, "SYSVOL scan disabled")
		return nil
	}
	if c.opt.ReadACL == nil {
		c.snap.AddGap(model.GapNTFSACL, "NTFS ACLs cannot be read on this platform")
	}
	shares := map[string]fs.FS{}
	failed := 0
	for _, g := range c.snap.GPOs {
		if c.ctx.Err() != nil {
			return c.ctx.Err()
		}
		root, rel, ok := SplitUNC(g.FileSysPath)
		if !ok {
			g.GPT = &model.GPT{Error: "invalid gPCFileSysPath"}
			failed++
			continue
		}
		key := strings.ToLower(root)
		fsys, seen := shares[key]
		if !seen {
			var err error
			fsys, err = c.opt.OpenShare(root)
			if err != nil {
				fsys = nil
			}
			shares[key] = fsys
		}
		if fsys == nil {
			g.GPT = &model.GPT{Error: "share " + root + " not reachable"}
			failed++
			continue
		}
		g.GPT = sysvol.ReadGPT(fsys, rel, c.aclFor(root))
		if !g.GPT.Readable {
			failed++
		}
	}
	if failed > 0 && failed == len(c.snap.GPOs) {
		c.snap.AddGap(model.GapSysvol, "no GPO folder could be read in SYSVOL")
	}
	return nil
}

func (c *collector) netlogon() error {
	if c.opt.OpenShare == nil {
		c.snap.AddGap(model.GapNetlogon, "NETLOGON scan disabled")
		return nil
	}
	root := `\\` + c.snap.Domain.DNSName + `\NETLOGON`
	fsys, err := c.opt.OpenShare(root)
	if err != nil {
		c.snap.AddGap(model.GapNetlogon, err.Error())
		return nil
	}
	sh := sysvol.ReadShare(fsys, ".", c.aclFor(root))
	sh.Path = root
	for i := range sh.Files {
		sh.Files[i].Path = path.Clean(sh.Files[i].Path)
	}
	if sh.Error != "" {
		c.snap.AddGap(model.GapNetlogon, sh.Error)
	}
	c.snap.Netlogon = sh
	return nil
}

func (c *collector) trusts() error {
	es, err := c.search(ldapx.Request{Base: "CN=System," + c.snap.RootDSE.DefaultNamingContext, Scope: ldapx.ScopeSub,
		Filter: "(objectClass=trustedDomain)",
		Attrs:  []string{"trustPartner", "flatName", "trustDirection", "trustType", "trustAttributes", "securityIdentifier"}})
	if err != nil {
		if ldapx.IsInsufficientRights(err) {
			c.snap.AddGap(model.GapTrusts, err.Error())
			return nil
		}
		return err
	}
	for _, e := range es {
		c.snap.Trusts = append(c.snap.Trusts, &model.Trust{DN: e.DN, Partner: e.Str("trustPartner"), FlatName: e.Str("flatName"),
			Direction: e.IntOr("trustDirection", 0), Type: e.IntOr("trustType", 0), Attributes: e.IntOr("trustAttributes", 0),
			SID: secdesc.SIDString(e.Bytes("securityIdentifier"))})
	}
	return nil
}

func (c *collector) psos() error {
	es, err := c.search(ldapx.Request{Base: "CN=Password Settings Container,CN=System," + c.snap.RootDSE.DefaultNamingContext,
		Scope: ldapx.ScopeOne, Filter: "(objectClass=msDS-PasswordSettings)",
		Attrs: []string{"name", "msDS-PasswordSettingsPrecedence", "msDS-MinimumPasswordLength", "msDS-PasswordHistoryLength",
			"msDS-PasswordComplexityEnabled", "msDS-LockoutThreshold", "msDS-PSOAppliesTo"}})
	if err != nil && !ldapx.IsInsufficientRights(err) {
		return err
	}
	if err != nil || len(es) == 0 {
		// A standard user usually sees an empty container: "none" and
		// "not allowed to see them" cannot be told apart.
		c.snap.AddGap(model.GapPSO, "Password Settings Container empty or not readable with this account")
		return nil
	}
	for _, e := range es {
		c.snap.PSOs = append(c.snap.PSOs, &model.PSO{DN: e.DN, Name: e.Str("name"),
			Precedence: e.IntOr("msDS-PasswordSettingsPrecedence", 0), MinPwdLength: e.IntOr("msDS-MinimumPasswordLength", 0),
			PwdHistoryLength: e.IntOr("msDS-PasswordHistoryLength", 0),
			Complexity:       strings.EqualFold(e.Str("msDS-PasswordComplexityEnabled"), "TRUE"),
			LockoutThreshold: e.IntOr("msDS-LockoutThreshold", 0), AppliesTo: e.Strs("msDS-PSOAppliesTo")})
	}
	return nil
}

func (c *collector) config() error {
	nc := c.snap.RootDSE.DefaultNamingContext
	cfg := c.snap.RootDSE.ConfigurationNamingContext
	// AdminSDHolder.
	if es, err := c.search(ldapx.Request{Base: "CN=AdminSDHolder,CN=System," + nc, Scope: ldapx.ScopeBase,
		Filter: "(objectClass=*)", Attrs: []string{"whenChanged"}, SD: true}); err == nil && len(es) > 0 && es[0].Has("nTSecurityDescriptor") {
		o := object(es[0])
		c.snap.AdminSDHolder = &o
	} else {
		c.snap.AddGap(model.GapAdminSD, "AdminSDHolder descriptor not readable")
	}
	// Recycle Bin optional feature.
	if es, err := c.search(ldapx.Request{Base: "CN=Recycle Bin Feature,CN=Optional Features,CN=Directory Service,CN=Windows NT,CN=Services," + cfg,
		Scope: ldapx.ScopeBase, Filter: "(objectClass=*)", Attrs: []string{"msDS-EnabledFeatureBL"}}); err == nil && len(es) > 0 {
		on := es[0].Has("msDS-EnabledFeatureBL")
		c.snap.RecycleBin = &on
	} else {
		c.snap.AddGap(model.GapRecycleBin, "Recycle Bin feature object not readable")
	}
	// WMI filters (named, not evaluated).
	if es, err := c.search(ldapx.Request{Base: "CN=SOM,CN=WMIPolicy,CN=System," + nc, Scope: ldapx.ScopeOne,
		Filter: "(objectClass=msWMI-Som)", Attrs: []string{"msWMI-ID", "msWMI-Name", "msWMI-Parm2"}}); err == nil {
		for _, e := range es {
			c.snap.WMIFilters = append(c.snap.WMIFilters, model.WMIFilter{DN: e.DN, ID: e.Str("msWMI-ID"), Name: e.Str("msWMI-Name"), Query: e.Str("msWMI-Parm2")})
		}
	}
	// Extended rights and schema GUIDs, to name object ACEs.
	c.snap.ExtendedRights = map[string]string{}
	if es, err := c.search(ldapx.Request{Base: "CN=Extended-Rights," + cfg, Scope: ldapx.ScopeOne,
		Filter: "(objectClass=controlAccessRight)", Attrs: []string{"displayName", "rightsGuid"}}); err == nil {
		for _, e := range es {
			if g := strings.ToLower(e.Str("rightsGuid")); g != "" {
				c.snap.ExtendedRights[g] = e.Str("displayName")
			}
		}
	}
	if !c.opt.SkipSchema {
		c.snap.SchemaGUIDs = map[string]string{}
		if es, err := c.search(ldapx.Request{Base: c.snap.RootDSE.SchemaNamingContext, Scope: ldapx.ScopeOne,
			Filter: "(schemaIDGUID=*)", Attrs: []string{"lDAPDisplayName", "schemaIDGUID"}}); err == nil {
			for _, e := range es {
				if g := secdesc.GUIDString(e.Bytes("schemaIDGUID")); g != "" {
					c.snap.SchemaGUIDs[g] = e.Str("lDAPDisplayName")
				}
			}
		} else {
			c.snap.AddGap(model.GapSchema, err.Error())
		}
	}
	return nil
}

func dnsFromDN(dn string) string {
	var parts []string
	for _, p := range strings.Split(dn, ",") {
		p = strings.TrimSpace(p)
		if len(p) > 3 && strings.EqualFold(p[:3], "dc=") {
			parts = append(parts, p[3:])
		}
	}
	return strings.ToLower(strings.Join(parts, "."))
}

// escapeFilter escapes a value for an LDAP filter (RFC 4515).
func escapeFilter(s string) string {
	r := strings.NewReplacer(`\`, `\5c`, `*`, `\2a`, `(`, `\28`, `)`, `\29`, "\x00", `\00`)
	return r.Replace(s)
}

// pki reads AD CS objects from the configuration partition. A missing
// container means no AD CS; a read error is a gap, never a failure.
func (c *collector) pki() error {
	base := "CN=Public Key Services,CN=Services," + c.snap.RootDSE.ConfigurationNamingContext
	p := &model.PKI{}
	one := func(dn string) *model.Object {
		es, err := c.search(ldapx.Request{Base: dn, Scope: ldapx.ScopeBase, Filter: "(objectClass=*)", Attrs: []string{"whenChanged"}, SD: true})
		if err != nil || len(es) == 0 {
			return nil
		}
		o := object(es[0])
		o.DN = dn
		return &o
	}
	p.Container = one(base)
	if p.Container == nil {
		c.snap.PKI = p
		return nil
	}
	p.Templates = one("CN=Certificate Templates," + base)
	p.NTAuth = one("CN=NTAuthCertificates," + base)
	cas, err := c.search(ldapx.Request{Base: "CN=Enrollment Services," + base, Scope: ldapx.ScopeOne, SD: true,
		Filter: "(objectClass=pKIEnrollmentService)", Attrs: []string{"cn", "dNSHostName", "certificateTemplates", "msPKI-Enrollment-Servers", "whenChanged"}})
	if err != nil {
		c.snap.AddGap(model.GapPKI, err.Error())
		c.snap.PKI = p
		return nil
	}
	for _, e := range cas {
		p.CAs = append(p.CAs, &model.EnrollmentService{Object: object(e), Name: e.Str("cn"), DNSHostName: e.Str("dNSHostName"),
			Templates: e.Strs("certificateTemplates"), EnrollmentServers: e.Strs("msPKI-Enrollment-Servers")})
	}
	p.Present = len(p.CAs) > 0
	ts, err := c.search(ldapx.Request{Base: "CN=Certificate Templates," + base, Scope: ldapx.ScopeOne, SD: true,
		Filter: "(objectClass=pKICertificateTemplate)", Attrs: []string{"cn", "displayName", "msPKI-Template-Schema-Version",
			"msPKI-Certificate-Name-Flag", "msPKI-Enrollment-Flag", "msPKI-RA-Signature", "pKIExtendedKeyUsage",
			"msPKI-Certificate-Application-Policy", "whenChanged"}})
	if err != nil {
		c.snap.AddGap(model.GapPKI, err.Error())
	}
	for _, e := range ts {
		p.Certs = append(p.Certs, &model.CertTemplate{Object: object(e), Name: e.Str("cn"), DisplayName: e.Str("displayName"),
			SchemaVersion: e.IntOr("msPKI-Template-Schema-Version", 1), NameFlag: int(uint32(e.IntOr("msPKI-Certificate-Name-Flag", 0))),
			EnrollmentFlag: e.IntOr("msPKI-Enrollment-Flag", 0), RASignatures: e.IntOr("msPKI-RA-Signature", 0),
			EKUs: e.Strs("pKIExtendedKeyUsage"), AppPolicies: e.Strs("msPKI-Certificate-Application-Policy")})
	}
	c.snap.PKI = p
	return nil
}
