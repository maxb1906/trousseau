# Trousseau

> **Wie heeft welke sleutels van het domein, en welke liggen onder de deurmat?**

[Français](README.md) · [English](README.en.md) · **Nederlands**

**Een hulpmiddel van de auditsuite [Géomètre](https://github.com/maxb1906/geometre)** (Arpent, Aplomb, Trousseau,
Relevé, Cadastre): de Géomètre-console voert het één keer per domein uit in het **Domeinoverzicht**, daarna
Aplomb op de domeincontrollers en Arpent.

Audit in **alleen-lezen** van een Active Directory-domein en van de hybride koppeling met Entra ID, vanaf elke
computer die lid is van het domein, met het **standaardgebruikersaccount** van de sessie. Trousseau is één
draagbaar Windows-uitvoerbaar bestand met een grafische interface (Wails) en een opdrachtregel, in het Frans,
Nederlands en Engels.

- Geen enkele schrijfactie in LDAP of SMB en geen offensieve actie (er wordt geen Kerberos-ticket aangevraagd).
  De waarde van cpassword wordt nooit bewaard of getoond; LAPS-wachtwoorden staan op een lijst van geweigerde
  kenmerken.
- Een controle die met het account niet te evalueren is, wordt als "niet te evalueren" gemeld.
- Elke bevinding vermeldt de DN, het kenmerk en de gelezen ruwe waarde.

```
trousseau                       # grafische interface (audit in de console als WebView2 ontbreekt)
trousseau audit [--dc DC] [--lent] [--out MAP] [--aplomb aplomb.json] [--lang fr|nl|en]
trousseau audit --inventaire inventaris.json
trousseau gpo-effectives PC-001
trousseau export --out inventaris.json
trousseau controles
trousseau suite info --json     # contract van de consoles (socle v2)
```

Uitvoer: zelfstandig HTML-rapport, JSON-rapport met versie (`trousseau.report/1`), samenvatting in Markdown en
de ruwe inventaris (offline opnieuw te analyseren, en door de console te importeren om doelen te kiezen:
`geometre targets import trousseau inventaris.json --ou "OU=Werkstations"`).

Afsluitcodes (contract v2 van de suites): 0 geen mislukte controle · 1 alleen gemiddelde fouten · 2 minstens één
kritieke of hoge fout · 3 uitvoeringsfout · 4 onderbroken · 7 verkeerd gebruik.

47 controles in zes families: PRIV (escalatiepaden), HYG (hygiëne), GPO (GPO en SYSVOL), HYB (hybride
koppeling), PKI (AD CS, ESC1 tot ESC8) en TIER (beheer per tier). `mapping/aplomb.yaml` koppelt de 57 regels van Aplomb aan de GPO-instellingen die ze corrigeren.

Compileren: `make test vet`, daarna `make build-all`. Licentie: GPL-3.0.
