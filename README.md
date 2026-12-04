# Trousseau

> **Qui détient quelles clés du domaine, et lesquelles traînent sous le paillasson ?**

**Outil de la suite d'audit [Géomètre](https://github.com/maxb1906/geometre)** (Arpent, Aplomb, Trousseau, Relevé,
Cadastre) : la console Géomètre le lance une fois par domaine dans le **Bilan domaine**, puis Aplomb sur les
contrôleurs de domaine et Arpent.

Trousseau audite **en lecture seule** un domaine Active Directory et son lien hybride Entra ID, depuis
n'importe quel poste joint au domaine, avec le **compte utilisateur standard** de la session. Il s'agit
d'un exécutable Windows portable qui embarque une interface graphique (Wails) et une ligne de commande.

**Français** · [English](README.en.md) · [Nederlands](README.nl.md)

## Principes

- **Lecture seule stricte** : l'outil n'expose que la recherche LDAP et ne fait aucune écriture LDAP ni SMB.
- **Aucune action offensive** : Kerberoasting et AS-REP Roasting sont détectés par lecture d'attributs.
  Aucun ticket TGS/AS n'est demandé, aucun hash n'est cassé.
- **Aucun secret lu** : la valeur des `cpassword` (GPP) n'est jamais conservée ni affichée. Les mots de passe
  LAPS (`ms-Mcs-AdmPwd`, `msLAPS-*Password`) font partie, avec d'autres attributs sensibles, d'une liste
  d'attributs refusés par la couche LDAP. Les requêtes `*` sont également refusées.
- **Aucun privilège requis** : un contrôle impossible à évaluer avec le compte utilisé est marqué
  « non évaluable », jamais ignoré.
- **Preuves vérifiables** : chaque constat cite le DN, l'attribut et la valeur brute lue.

## Utilisation

Double-cliquer sur `trousseau.exe` ouvre l'interface. Elle permet de cocher l'autorisation d'audit, de
lancer la collecte et de parcourir les résultats, les chemins d'élévation, les GPO effectives d'un poste,
le pont Aplomb et l'inventaire. Elle permet aussi d'enregistrer les rapports.

Si le runtime WebView2 est absent, ce qui est fréquent sur Windows Server, l'audit se lance en console.
Le profil WebView2 est créé dans `%TEMP%\trousseau-webview2\<pid>` et supprimé à la fermeture : rien ne reste sur
la machine auditée (exception assumée à la règle « `<outil>-data` » du contrat des suites).

```
trousseau audit [--dc dc01.lab.local] [--lent] [--out dossier] [--aplomb rapport-aplomb.json] [--lang fr|nl|en]
trousseau audit --inventaire inventaire.json      # analyse hors ligne d'un inventaire déjà collecté
trousseau gpo-effectives PC-001                   # GPO appliquées à un ordinateur, dans l'ordre de priorité
trousseau export --out inventaire.json            # inventaire brut, sans contrôles
trousseau controles                               # catalogue des 47 contrôles
trousseau suite info --json                       # contrat des consoles (voir plus bas)
```

Interface, rapports et constats en **français, néerlandais et anglais**.

Seuils réglables : `--dormance 90`, `--krbtgt 180`, `--mdp-ancien 365`, `--sso 30`.

`--lent` ajoute une pause entre les pages LDAP. Defender for Identity et certains EDR peuvent signaler
l'énumération LDAP : prévenez l'équipe sécurité avant l'audit.

### Sorties

- `trousseau-<domaine>-<date>.html` : rapport autonome (aucun CDN) avec scores par famille, top 10 des
  actions, chemins d'élévation, contrôles détaillés avec preuves et remédiation PowerShell, pont Aplomb
  et annexe d'inventaire.
- `.json` : rapport au schéma versionné `trousseau.report/1`.
- `.md` : résumé.
- `-inventaire.json` : instantané brut. Il permet de relancer l'analyse plus tard, sur n'importe quelle
  machine, y compris sous Linux.

### Codes de sortie (contrat v2 des suites)

| Code | Sens |
|---|---|
| 0 | Aucun contrôle en défaut |
| 1 | Défauts de gravité moyenne uniquement |
| 2 | Au moins un défaut critique ou élevé |
| 3 | Erreur d'exécution (DC injoignable, inventaire illisible…) |
| 4 | Interrompu |
| 7 | Mauvaise utilisation (commande ou option inconnue) |

### Mode suite (console Géomètre)

`trousseau suite run --profile rapide --out … --data …` : profil unique `rapide`, portée **domaine**, exécuté
**une fois depuis la console** (poste joint au domaine, compte standard) ; l'autorisation d'audit est l'écran
de confirmation de la console. Paramètres : `dc`, `domaine`, `lent`, `sysvol`, `aplomb`, seuils (`dormance`,
`krbtgt`, `mdp_ancien`, `sso`) et `inventaire` (analyse hors ligne d'un export). Le dossier de sortie reçoit
`result.json` (un point d'attention par contrôle en défaut, une lacune par contrôle non évaluable, score),
les rapports HTML, JSON et Markdown et l'inventaire brut.

L'inventaire (`trousseau export`) sert aussi à la console pour **choisir les cibles** :
`geometre targets import trousseau inventaire.json --ou "OU=Postes"`.

## Contrôles

| Famille | Contenu |
|---|---|
| PRIV (11) | Kerberoast, AS-REP, délégations sans contrainte, contrainte et RBCD, DCSync, ACL dangereuses de groupes larges, groupes privilégiés, sIDHistory, MachineAccountQuota, GPO modifiables liées à des comptes sensibles |
| HYG (14) | Admins dormants, mots de passe sans expiration, PASSWD_NOTREQD, mots de passe anciens, krbtgt, politique de mot de passe, PSO, OS obsolètes, objets dormants, Protected Users, LAPS, niveaux fonctionnels et Corbeille, approbations, pré-Windows 2000 |
| GPO (6) | GPO non liées, GPO incohérentes AD/SYSVOL, cpassword, scripts modifiables, identifiants en clair, paramètres de sécurité (signature LDAP/SMB, NTLM, LM, droits) |
| HYB (6) | Entra Connect / Cloud Sync, droits du connecteur, serveur de niveau 0, clé et ACL d'AZUREADSSOACC, admins synchronisés |
| PKI (7) | AD CS : ESC1 (sujet fourni), ESC2 (tout usage), ESC3 (agent d'inscription), ESC4 (modèle modifiable), ESC5 (objets PKI), ESC6/7 (à vérifier sur l'AC, non lisible en LDAP), ESC8 (inscription web à confirmer par Arpent) |
| TIER (3) | comptes de niveau 0 non restreints, utilisés dans des groupes métier, ouverture de session non interdite sur les postes et serveurs |

## Pont avec Aplomb

`mapping/aplomb.yaml` associe chacune des 57 règles d'Aplomb v2.0.0 au paramètre de GPO qui la corrige
(Registry.pol, GptTmpl.inf, préférence ou groupe restreint), ou indique qu'aucune GPO ne la corrige.

- **Sans rapport Aplomb** : le rapport indique, pour chaque règle, la GPO qui la règle déjà, celle qui la
  règle mal, ou l'absence de GPO.
- **Avec `--aplomb rapport.json`** : pour chaque faille du poste, Trousseau calcule les GPO effectives et
  explique la situation. La GPO conforme existe mais ne s'applique pas (filtrage, blocage, lien ailleurs),
  une GPO non conforme l'emporte, ou aucune GPO n'existe et il faut en créer une dans l'OU indiquée.

## Compilation (devbox Linux)

```
make test          # tests Go (parseurs, contrôles, rapports, liaisons GUI, contrat suite) à partir de testdata/
make vet           # go vet Linux et Windows (amd64, arm64)
make build-all     # dist/trousseau-windows-{amd64,arm64}.exe : frontend Svelte + icône/manifeste + balises Wails
make cli           # exe ligne de commande seule (sans Node.js)
make fixtures      # régénère testdata/ (domaines de lab synthétiques)
```

Prérequis : Go 1.27 et Node.js LTS (pour `make build-all`). Code commun de la suite : module
[`github.com/maxb1906/socle/v2`](https://github.com/maxb1906/socle) (contrat des consoles). Le code propre à Windows (SSPI, DsGetDcName,
ACL NTFS, WebView2) est isolé derrière des balises de build. Tout le reste se teste sous Linux.

Recette sur le lab Windows : [docs/recette-lab.md](docs/recette-lab.md).

## Licence

GPL-3.0. Voir [LICENSE](LICENSE).
