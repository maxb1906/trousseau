# Trousseau

**Read-only** audit of an Active Directory domain and of its Entra ID hybrid link. It runs from any
domain-joined machine with the **standard user account** of the session. Trousseau is a single portable
Windows executable that provides a graphical interface (Wails) and a command line.

- It never writes over LDAP or SMB and takes no offensive action (no Kerberos ticket is requested). It never
  keeps or shows a cpassword value, and LAPS passwords are on a list of refused attributes.
- A control that cannot be evaluated with the account is reported as "not evaluable".
- Each finding cites the DN, the attribute and the raw value read.

```
trousseau                       # GUI (console audit if WebView2 is missing)
trousseau audit [--dc DC] [--slow] [--out DIR] [--aplomb aplomb.json] [--lang en]
trousseau audit --inventaire snapshot.json
trousseau gpo-effectives PC-001
trousseau export --out snapshot.json
trousseau controls
```

Outputs:

- a self-contained HTML report;
- a versioned JSON report (`trousseau.report/1`);
- a Markdown summary;
- the raw inventory, which can be analysed again offline.

There are 37 controls in four families: PRIV, HYG, GPO and HYB.

`mapping/aplomb.yaml` maps the 57 Aplomb rules to the GPO settings that fix them.

Build: `make test`, then `make windows` → `dist/trousseau.exe`.

Licence: GPL-3.0.
