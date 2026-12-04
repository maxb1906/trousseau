# Trousseau

> **Who holds which keys to the domain, and which ones are left under the doormat?**

[Français](README.md) · **English** · [Nederlands](README.nl.md)

**A tool of the [Géomètre](https://github.com/maxb1906/geometre) audit suite** (Arpent, Aplomb, Trousseau, Relevé,
Cadastre): the Géomètre console runs it once per domain in the **Domain assessment**, then Aplomb on the domain
controllers and Arpent.

**Read-only** audit of an Active Directory domain and of its Entra ID hybrid link. It runs from any
domain-joined machine with the **standard user account** of the session. Trousseau is a single portable
Windows executable that provides a graphical interface (Wails) and a command line, in French, Dutch and English.

- It never writes over LDAP or SMB and takes no offensive action (no Kerberos ticket is requested). It never
  keeps or shows a cpassword value, and LAPS passwords are on a list of refused attributes.
- A control that cannot be evaluated with the account is reported as "not evaluable".
- Each finding cites the DN, the attribute and the raw value read.

```
trousseau                       # GUI (console audit if WebView2 is missing)
trousseau audit [--dc DC] [--slow] [--out DIR] [--aplomb aplomb.json] [--lang fr|nl|en]
trousseau audit --inventaire snapshot.json
trousseau gpo-effectives PC-001
trousseau export --out snapshot.json
trousseau controls
trousseau suite info --json     # console contract (socle v2)
```

Outputs:

- a self-contained HTML report;
- a versioned JSON report (`trousseau.report/1`);
- a Markdown summary;
- the raw inventory, which can be analysed again offline (and imported by the console to pick targets:
  `geometre targets import trousseau snapshot.json --ou "OU=Workstations"`).

Exit codes (suite contract v2): 0 no failed control · 1 medium failures only · 2 at least one critical or high
failure · 3 execution error · 4 interrupted · 7 usage error.

Suite mode: `trousseau suite run --profile rapide …`, domain scope, run once from the console; parameters `dc`,
`domaine`, `lent`, `sysvol`, `aplomb`, thresholds and `inventaire` (offline analysis). `result.json` lists one
finding per failed control and one gap per non-evaluable control.

There are 47 controls in six families: PRIV, HYG, GPO, HYB, PKI (AD CS, ESC1 to ESC8) and TIER (tiered administration).
`mapping/aplomb.yaml` maps the 57 Aplomb rules to the GPO settings that fix them.

Build: `make test vet`, then `make build-all` → `dist/trousseau-windows-{amd64,arm64}.exe`.
Lab acceptance: [docs/recette-lab.md](docs/recette-lab.md).

Licence: GPL-3.0.
