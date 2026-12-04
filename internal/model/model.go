// Package model holds the normalised snapshot of a domain: everything the
// collector read from LDAP, SYSVOL and the rootDSE. Checks only work from a
// snapshot, so they can be replayed offline (tests, re-analysis) without a DC.
package model

import (
	"strings"
	"time"
)

// SnapshotSchema is the version of the snapshot JSON format.
const SnapshotSchema = 1

// Snapshot is the raw inventory of a domain.
type Snapshot struct {
	Schema      int       `json:"schema"`
	Tool        string    `json:"tool"`
	Version     string    `json:"version"`
	CollectedAt time.Time `json:"collected_at"`
	DurationMS  int64     `json:"duration_ms"`
	Source      Source    `json:"source"`
	RootDSE     RootDSE   `json:"root_dse"`
	Domain      Domain    `json:"domain"`

	Users      []*User     `json:"users"`
	Computers  []*Computer `json:"computers"`
	Groups     []*Group    `json:"groups"`
	OUs        []*OU       `json:"ous"`
	GPOs       []*GPO      `json:"gpos"`
	Trusts     []*Trust    `json:"trusts"`
	PSOs       []*PSO      `json:"psos"`
	WMIFilters []WMIFilter `json:"wmi_filters,omitempty"`

	// AdminSDHolder is the security descriptor of CN=AdminSDHolder,CN=System.
	AdminSDHolder *Object `json:"admin_sd_holder,omitempty"`
	// RecycleBin is nil when it could not be determined.
	RecycleBin *bool `json:"recycle_bin,omitempty"`
	// SchemaGUIDs and ExtendedRights name the GUIDs found in object ACEs.
	SchemaGUIDs    map[string]string `json:"schema_guids,omitempty"`
	ExtendedRights map[string]string `json:"extended_rights,omitempty"`

	// PKI is AD CS as published in the configuration partition (nil: not read).
	PKI *PKI `json:"pki,omitempty"`

	// Netlogon lists the scripts found in the NETLOGON share.
	Netlogon *Share `json:"netlogon,omitempty"`

	// Gaps lists what could not be read with this account.
	Gaps []Gap `json:"gaps,omitempty"`
}

// Source describes who collected the snapshot, from where.
type Source struct {
	Account  string `json:"account"`
	Machine  string `json:"machine"`
	DC       string `json:"dc"`
	Domain   string `json:"domain"`
	Forest   string `json:"forest,omitempty"`
	BindMode string `json:"bind_mode"` // ldaps, starttls, ldap (no integrity), offline
	Slow     bool   `json:"slow,omitempty"`
}

// RootDSE holds the rootDSE attributes used by the checks.
type RootDSE struct {
	DefaultNamingContext       string `json:"default_naming_context"`
	ConfigurationNamingContext string `json:"configuration_naming_context"`
	SchemaNamingContext        string `json:"schema_naming_context"`
	RootDomainNamingContext    string `json:"root_domain_naming_context,omitempty"`
	DNSHostName                string `json:"dns_host_name"`
	DomainFunctionality        int    `json:"domain_functionality"`
	ForestFunctionality        int    `json:"forest_functionality"`
	DCFunctionality            int    `json:"dc_functionality"`
}

// Domain is the domain root object (domainDNS) and its password policy.
type Domain struct {
	Object
	DNSName             string `json:"dns_name"`
	NetBIOS             string `json:"netbios,omitempty"`
	MachineAccountQuota *int   `json:"machine_account_quota,omitempty"`
	MinPwdLength        *int   `json:"min_pwd_length,omitempty"`
	PwdHistoryLength    *int   `json:"pwd_history_length,omitempty"`
	LockoutThreshold    *int   `json:"lockout_threshold,omitempty"`
	PwdProperties       *int   `json:"pwd_properties,omitempty"`
	// Durations in raw 100 ns negative intervals, as stored.
	MaxPwdAge       *int64 `json:"max_pwd_age,omitempty"`
	MinPwdAge       *int64 `json:"min_pwd_age,omitempty"`
	LockoutDuration *int64 `json:"lockout_duration,omitempty"`
	LockoutWindow   *int64 `json:"lockout_window,omitempty"`
	GPLink          string `json:"gplink,omitempty"`
	GPOptions       int    `json:"gpoptions,omitempty"`
	FunctionalLevel int    `json:"functional_level"`
}

// Object holds the attributes common to every directory object.
type Object struct {
	DN          string     `json:"dn"`
	SID         string     `json:"sid,omitempty"`
	WhenCreated *time.Time `json:"when_created,omitempty"`
	WhenChanged *time.Time `json:"when_changed,omitempty"`
	// SD is the raw nTSecurityDescriptor (owner, group, DACL), when read.
	SD []byte `json:"sd,omitempty"`
}

// Account holds the attributes shared by users and computers.
type Account struct {
	Object
	SAM                 string     `json:"sam"`
	UAC                 int        `json:"uac"`
	AdminCount          int        `json:"admin_count,omitempty"`
	PrimaryGroupID      int        `json:"primary_group_id,omitempty"`
	PwdLastSet          *time.Time `json:"pwd_last_set,omitempty"`
	LastLogon           *time.Time `json:"last_logon,omitempty"` // lastLogonTimestamp
	SPNs                []string   `json:"spns,omitempty"`
	AllowedToDelegateTo []string   `json:"allowed_to_delegate_to,omitempty"`
	// RBCD is the raw msDS-AllowedToActOnBehalfOfOtherIdentity descriptor.
	RBCD        []byte   `json:"rbcd,omitempty"`
	SIDHistory  []string `json:"sid_history,omitempty"`
	MemberOf    []string `json:"member_of,omitempty"`
	Description string   `json:"description,omitempty"`
}

// User is a user account (objectCategory=person).
type User struct {
	Account
	UPN         string `json:"upn,omitempty"`
	DisplayName string `json:"display_name,omitempty"`
	// SyncAnchor is true when mS-DS-ConsistencyGuid is set (Entra Connect anchor).
	SyncAnchor bool `json:"sync_anchor,omitempty"`
	// Workstations is userWorkstations (logon restricted to these computers).
	Workstations string `json:"workstations,omitempty"`
	// Silo is msDS-AssignedAuthNPolicySilo (authentication policy silo DN).
	Silo string `json:"silo,omitempty"`
}

// Computer is a computer account.
type Computer struct {
	Account
	DNSHostName string `json:"dns_host_name,omitempty"`
	OS          string `json:"os,omitempty"`
	OSVersion   string `json:"os_version,omitempty"`
	// LAPS: only the presence of the expiration attributes is read, never a password.
	LAPSLegacy  bool       `json:"laps_legacy,omitempty"`
	LAPSWindows bool       `json:"laps_windows,omitempty"`
	LAPSExpiry  *time.Time `json:"laps_expiry,omitempty"`
}

// Group is a security or distribution group.
type Group struct {
	Object
	SAM         string   `json:"sam"`
	GroupType   int      `json:"group_type"`
	AdminCount  int      `json:"admin_count,omitempty"`
	Members     []string `json:"members,omitempty"` // DNs
	Description string   `json:"description,omitempty"`
}

// OU is an organizational unit (or a container carrying a gPLink).
type OU struct {
	Object
	Name      string `json:"name"`
	GPLink    string `json:"gplink,omitempty"`
	GPOptions int    `json:"gpoptions,omitempty"` // 1 = block inheritance
}

// GPO is a group policy object: its container in AD (GPC) and, when SYSVOL
// was readable, its template (GPT).
type GPO struct {
	Object
	GUID              string `json:"guid"` // "{31B2F340-…}"
	DisplayName       string `json:"display_name"`
	FileSysPath       string `json:"file_sys_path,omitempty"`
	VersionNumber     int    `json:"version_number"`
	Flags             int    `json:"flags"` // 1 user side disabled, 2 computer side disabled
	WMIFilter         string `json:"wmi_filter,omitempty"`
	MachineExtensions string `json:"machine_extensions,omitempty"`
	UserExtensions    string `json:"user_extensions,omitempty"`
	GPT               *GPT   `json:"gpt,omitempty"`
}

// GPT is what was read from the policy folder in SYSVOL.
type GPT struct {
	Readable bool   `json:"readable"`
	Error    string `json:"error,omitempty"`
	Version  *int   `json:"version,omitempty"` // GPT.INI
	// Settings are normalised policy settings from GptTmpl.inf, Registry.pol and GPP Registry.xml.
	Settings []Setting `json:"settings,omitempty"`
	// Privileges from [Privilege Rights] (SeDebugPrivilege → SIDs or names).
	Privileges map[string][]string `json:"privileges,omitempty"`
	// GroupMembership from [Group Membership] and GPP Groups.xml.
	GroupMembership []GroupMembership `json:"group_membership,omitempty"`
	// CPasswords lists GPP items carrying a cpassword. The value itself is never kept.
	CPasswords []CPassword `json:"cpasswords,omitempty"`
	Scripts    []File      `json:"scripts,omitempty"`
	Files      int         `json:"files"`
}

// Setting is one normalised policy setting.
type Setting struct {
	Scope  string `json:"scope"`  // machine, user
	Source string `json:"source"` // registry_pol, gpttmpl, gpp_registry
	// Kind: registry (Key\Name = Value), system_access ([System Access]),
	// kerberos ([Kerberos Policy]), service ([Service General Setting]).
	Kind  string `json:"kind"`
	Key   string `json:"key"`
	Name  string `json:"name"`
	Type  string `json:"type,omitempty"` // REG_DWORD, REG_SZ…
	Value string `json:"value"`
	// Delete is true for Registry.pol "**del." entries.
	Delete bool   `json:"delete,omitempty"`
	File   string `json:"file"`
}

// GroupMembership is a restricted-group or GPP group definition.
type GroupMembership struct {
	Group   string   `json:"group"` // name or *SID
	Members []string `json:"members,omitempty"`
	Action  string   `json:"action,omitempty"` // GPP: U, R, C, D
	File    string   `json:"file"`
}

// CPassword records that a GPP file contains a non-empty cpassword attribute.
type CPassword struct {
	File     string `json:"file"`
	Element  string `json:"element"`
	Name     string `json:"name,omitempty"`
	UserName string `json:"user_name,omitempty"`
	Changed  string `json:"changed,omitempty"`
}

// File is a script or file read from SYSVOL or NETLOGON.
type File struct {
	Path string `json:"path"`
	Size int64  `json:"size"`
	// SD is the NTFS security descriptor read over SMB (Windows only).
	SD    []byte    `json:"sd,omitempty"`
	SDErr string    `json:"sd_error,omitempty"`
	Hits  []CredHit `json:"hits,omitempty"`
}

// CredHit is a likely clear-text credential in a script, with a masked excerpt.
type CredHit struct {
	Line    int    `json:"line"`
	Pattern string `json:"pattern"`
	Excerpt string `json:"excerpt"`
}

// Share is the content of a file share that was scanned.
type Share struct {
	Path  string `json:"path"`
	Files []File `json:"files"`
	Error string `json:"error,omitempty"`
	SD    []byte `json:"sd,omitempty"` // root folder
}

// Trust is a trustedDomain object.
type Trust struct {
	DN         string `json:"dn"`
	Partner    string `json:"partner"`
	FlatName   string `json:"flat_name,omitempty"`
	Direction  int    `json:"direction"`  // 1 inbound, 2 outbound, 3 both
	Type       int    `json:"type"`       // 1 downlevel, 2 uplevel, 3 MIT
	Attributes int    `json:"attributes"` // TRUST_ATTRIBUTE_*
	SID        string `json:"sid,omitempty"`
}

// PSO is a fine-grained password policy.
type PSO struct {
	DN               string   `json:"dn"`
	Name             string   `json:"name"`
	Precedence       int      `json:"precedence"`
	MinPwdLength     int      `json:"min_pwd_length"`
	PwdHistoryLength int      `json:"pwd_history_length"`
	Complexity       bool     `json:"complexity"`
	LockoutThreshold int      `json:"lockout_threshold"`
	AppliesTo        []string `json:"applies_to,omitempty"`
}

// WMIFilter is an msWMI-Som object (the query is not evaluated).
type WMIFilter struct {
	DN    string `json:"dn"`
	ID    string `json:"id"`
	Name  string `json:"name"`
	Query string `json:"query,omitempty"`
}

// Gap records an item the account could not read.
type Gap struct {
	Item   string `json:"item"`
	Reason string `json:"reason"`
}

// HasGap reports whether item is listed as a gap.
func (s *Snapshot) HasGap(item string) bool {
	for _, g := range s.Gaps {
		if g.Item == item {
			return true
		}
	}
	return false
}

// AddGap records a gap once.
func (s *Snapshot) AddGap(item, reason string) {
	if !s.HasGap(item) {
		s.Gaps = append(s.Gaps, Gap{Item: item, Reason: reason})
	}
}

// Gap items.
const (
	GapPSO        = "pso"
	GapSysvol     = "sysvol"
	GapNetlogon   = "netlogon"
	GapNTFSACL    = "ntfs_acl"
	GapSchema     = "schema"
	GapRecycleBin = "recycle_bin"
	GapAdminSD    = "admin_sd_holder"
	GapSD         = "security_descriptors"
	GapTrusts     = "trusts"
	GapPKI        = "pki"
)

// userAccountControl flags.
const (
	UACScript              = 0x0001
	UACDisabled            = 0x0002
	UACPasswdNotReqd       = 0x0020
	UACNormalAccount       = 0x0200
	UACWorkstationTrust    = 0x1000
	UACServerTrust         = 0x2000
	UACDontExpirePassword  = 0x10000
	UACSmartcardRequired   = 0x40000
	UACTrustedForDeleg     = 0x80000
	UACNotDelegated        = 0x100000
	UACDontReqPreauth      = 0x400000
	UACTrustedToAuthForDel = 0x1000000
	UACPartialSecretsAcct  = 0x4000000 // RODC
)

// Enabled reports whether the account is not disabled.
func (a *Account) Enabled() bool { return a.UAC&UACDisabled == 0 }

// Has reports whether all bits of flag are set in userAccountControl.
func (a *Account) Has(flag int) bool { return a.UAC&flag == flag }

// IsDC reports whether the computer is a (possibly read-only) domain controller.
func (c *Computer) IsDC() bool {
	return c.UAC&UACServerTrust != 0 || c.UAC&UACPartialSecretsAcct != 0 || c.PrimaryGroupID == 516 || c.PrimaryGroupID == 521
}

// CN returns the first RDN value of a DN ("CN=Bob,OU=x" → "Bob").
func CN(dn string) string {
	p := splitDN(dn)
	if len(p) == 0 {
		return dn
	}
	if i := strings.IndexByte(p[0], '='); i >= 0 {
		return unescape(p[0][i+1:])
	}
	return p[0]
}

// Parent returns the parent DN ("" at the top).
func Parent(dn string) string {
	p := splitDN(dn)
	if len(p) <= 1 {
		return ""
	}
	return strings.Join(p[1:], ",")
}

// SameDN compares two DNs case-insensitively, ignoring spaces after commas.
func SameDN(a, b string) bool { return NormDN(a) == NormDN(b) }

// NormDN returns a canonical lower-case form of a DN for map keys.
func NormDN(dn string) string {
	p := splitDN(dn)
	for i := range p {
		p[i] = strings.ToLower(strings.TrimSpace(p[i]))
	}
	return strings.Join(p, ",")
}

// IsUnder reports whether dn is equal to or below base.
func IsUnder(dn, base string) bool {
	d, b := NormDN(dn), NormDN(base)
	return d == b || strings.HasSuffix(d, ","+b)
}

func splitDN(dn string) []string {
	var parts []string
	var cur strings.Builder
	esc := false
	for _, r := range dn {
		switch {
		case esc:
			cur.WriteRune(r)
			esc = false
		case r == '\\':
			cur.WriteRune(r)
			esc = true
		case r == ',':
			parts = append(parts, strings.TrimSpace(cur.String()))
			cur.Reset()
		default:
			cur.WriteRune(r)
		}
	}
	if cur.Len() > 0 {
		parts = append(parts, strings.TrimSpace(cur.String()))
	}
	return parts
}

func unescape(s string) string {
	if !strings.Contains(s, `\`) {
		return s
	}
	var b strings.Builder
	esc := false
	for _, r := range s {
		if esc {
			b.WriteRune(r)
			esc = false
			continue
		}
		if r == '\\' {
			esc = true
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

// FileTime converts a Windows FILETIME (100 ns since 1601) to a time; nil for 0 or "never".
func FileTime(v int64) *time.Time {
	if v <= 0 || v == 0x7FFFFFFFFFFFFFFF {
		return nil
	}
	const epochDiff = 116444736000000000
	t := time.Unix(0, (v-epochDiff)*100).UTC()
	return &t
}

// DaysSince returns whole days between t and now (-1 if t is nil).
func DaysSince(t *time.Time, now time.Time) int {
	if t == nil {
		return -1
	}
	return int(now.Sub(*t).Hours() / 24)
}

// Interval100ns converts a negative AD interval (maxPwdAge…) to a duration.
func Interval100ns(v int64) time.Duration {
	if v < 0 {
		v = -v
	}
	if v == 0x7FFFFFFFFFFFFFFF || v == -0x8000000000000000 {
		return 0
	}
	return time.Duration(v * 100)
}
