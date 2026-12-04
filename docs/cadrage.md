---
projet: Trousseau
statut: cadrage
famille: suite d'outils portables (Arpent, Aplomb, Jalon, Rodage, Cadastre, Tamis, Scellé, Relevé)
date: 2026-11-26
---

# Trousseau — audit en lecture seule d'Active Directory et du lien hybride Entra ID

> **Qui détient quelles clés du domaine, et lesquelles traînent sous le paillasson ?**

## 1. Pourquoi ce nom

Dans un domaine, une bonne part de la sécurité tient à des clés : tickets Kerberos, hash du compte krbtgt, droits de réplication, délégations. On les confie à des comptes et on oublie souvent de les reprendre. Trousseau fait l'inventaire de ces clés et repère les doubles qui ne devraient pas exister. C'est un mot français court, sans accent gênant pour un binaire, et dans le même registre concret que les autres outils de la suite (Arpent, Aplomb, Jalon, Cadastre…).

Autres noms possibles : **Charpente** (la structure porteuse de la PME) et **Filiation** (qui hérite de quoi, entre OU, GPO et groupes imbriqués).

## 2. Place dans la suite

| Outil | Ce qu'il voit |
|---|---|
| Arpent | Les machines présentes sur le réseau |
| Aplomb | La configuration locale d'un poste ou d'un serveur |
| **Trousseau** | **L'annuaire : identités, privilèges, GPO, lien Entra ID** |

Trousseau couvre la couche qui manquait, celle qui décide de ce que chaque poste a le droit de faire. Le lien avec Aplomb est au cœur du projet (§ 7).

## 3. Concept

- Un **exe portable Windows** qu'on lance depuis n'importe quel poste joint au domaine.
- Il tourne avec un **compte utilisateur standard**, celui de la session ouverte : Kerberos via SSPI, sans demander de mot de passe.
- Il est en **lecture seule stricte** : aucune écriture LDAP ni SMB, aucune modification d'objet.
- Il lit trois sources :
  - **LDAP** : objets, attributs et descripteurs de sécurité ;
  - **SMB** : le partage `\\domaine\SYSVOL` (GPO, scripts) ;
  - **rootDSE** : niveaux fonctionnels et contrôleurs de domaine.
- Il produit un **rapport HTML autonome**, un **JSON** exploitable (notamment par Aplomb) et un résumé Markdown.

## 4. Principes non négociables

1. **Aucune action offensive.** Le Kerberoasting et l'AS-REP Roasting sont détectés uniquement en lisant les attributs (SPN sur un compte utilisateur, flag `DONT_REQ_PREAUTH`). L'outil ne demande jamais de ticket TGS ou AS et ne tente aucun cassage. On évite ainsi les événements 4769/4768 suspects, et le risque juridique reste faible.
2. **Aucun privilège requis.** Si un contrôle a besoin de droits qu'un utilisateur standard n'a pas, il est marqué « non évaluable avec ce compte ». L'outil ne le saute pas en silence.
3. **Faible bruit.** Les requêtes sont paginées et filtrées, avec un débit réglable (`--lent`). L'outil prévient que Defender for Identity ou d'autres EDR peuvent signaler une énumération LDAP.
4. **Preuves vérifiables.** Chaque constat cite le DN, l'attribut et la valeur brute lue.
5. **Usage autorisé uniquement.** Un avertissement est affiché au lancement, et le rapport inclut l'horodatage, le compte et la machine source.

## 5. Catalogue de contrôles v1

Les identifiants suivent le format `TRS-<FAMILLE>-NNN`. Chaque contrôle a une sévérité (critique / élevée / moyenne / info), une preuve et une remédiation PowerShell proposée (module `ActiveDirectory`), à titre indicatif.

### 5.1 PRIV — chemins d'élévation évidents

| ID | Contrôle | Source |
|---|---|---|
| PRIV-001 | Comptes utilisateurs avec `servicePrincipalName` (Kerberoastables), avec un poids plus élevé s'ils sont membres de groupes privilégiés ou si leur mot de passe est ancien | LDAP |
| PRIV-002 | Comptes avec `DONT_REQ_PREAUTH` (AS-REP Roastables) | `userAccountControl` |
| PRIV-003 | Délégation sans contrainte (`TRUSTED_FOR_DELEGATION`) sur des comptes autres que les DC | `userAccountControl` |
| PRIV-004 | Délégation contrainte avec transition de protocole (`msDS-AllowedToDelegateTo` + `TRUSTED_TO_AUTH_FOR_DELEGATION`), en particulier vers des SPN de DC | LDAP |
| PRIV-005 | RBCD configurée (`msDS-AllowedToActOnBehalfOfOtherIdentity`) sur des objets sensibles | LDAP |
| PRIV-006 | Droits de réplication (DCSync) accordés hors DC et hors groupes attendus, sur la racine du domaine | `nTSecurityDescriptor` |
| PRIV-007 | ACL dangereuses (GenericAll, GenericWrite, WriteDacl, WriteOwner, AllExtendedRights, reset de mot de passe) détenues par des groupes larges (Domain Users, Authenticated Users, Everyone) sur des OU, des GPO, AdminSDHolder ou des groupes privilégiés | `nTSecurityDescriptor` |
| PRIV-008 | Membres directs et imbriqués des groupes privilégiés (Domain/Enterprise/Schema Admins, Administrators, Account/Backup/Server/Print Operators, DnsAdmins, Group Policy Creator Owners) | LDAP, résolution récursive |
| PRIV-009 | `sIDHistory` renseigné sur des comptes | LDAP |
| PRIV-010 | `ms-DS-MachineAccountQuota` > 0 (un utilisateur standard peut créer des comptes ordinateur) | racine du domaine |
| PRIV-011 | Droits de modification sur une GPO liée à une OU contenant des comptes privilégiés ou des DC | ACL des GPO + `gPLink` |

Pour les ACL, l'outil lit le descripteur de sécurité avec le contrôle `SD_FLAGS` (owner, groupe et DACL, sans SACL). Un utilisateur standard y a accès.

### 5.2 HYG — hygiène de l'annuaire

| ID | Contrôle |
|---|---|
| HYG-001 | Comptes admin (`adminCount=1` ou membres privilégiés) dormants (`lastLogonTimestamp` > 90 j, seuil réglable) |
| HYG-002 | Mots de passe qui n'expirent jamais (`DONT_EXPIRE_PASSWORD`), séparés en comptes admin et comptes ordinaires |
| HYG-003 | `PASSWD_NOTREQD` positionné |
| HYG-004 | Mots de passe anciens (`pwdLastSet`) sur les comptes privilégiés et les comptes de service |
| HYG-005 | krbtgt non renouvelé depuis plus de 180 j |
| HYG-006 | Politique de mot de passe du domaine faible (longueur, historique, verrouillage), lue sur la racine et dans la Default Domain Policy |
| HYG-007 | PSO (politiques fines) : généralement illisibles pour un utilisateur standard, d'où un statut « non évaluable » explicite |
| HYG-008 | OS obsolètes actifs : Windows 7/8.1, Server 2008/2012/2012 R2 (`operatingSystem` + connexion récente) |
| HYG-009 | Ordinateurs dormants (aucune connexion depuis plus de 90 j) et comptes utilisateurs désactivés restés dans des groupes privilégiés |
| HYG-010 | Groupe Protected Users vide ou ne contenant aucun admin |
| HYG-011 | Couverture LAPS : attributs Windows LAPS ou LAPS legacy présents ou absents sur les ordinateurs. Lecture de la présence d'expiration seulement, jamais du mot de passe |
| HYG-012 | Niveau fonctionnel de domaine et de forêt, Corbeille AD activée ou non |
| HYG-013 | Approbations (`trustedDomain`) : sens, transitivité, filtrage SID |
| HYG-014 | « Pré-Windows 2000 Compatible Access » contenant Everyone ou Anonymous |

### 5.3 GPO — GPO et SYSVOL

| ID | Contrôle |
|---|---|
| GPO-001 | GPO non liées (aucun `gPLink` ne les référence) |
| GPO-002 | GPO vides, désactivées ou incohérentes entre AD et SYSVOL (version du GPC différente de celle du GPT) |
| GPO-003 | Mots de passe GPP (`cpassword` dans Groups.xml, Services.xml, ScheduledTasks.xml…) : constat critique. La valeur est seulement signalée, jamais déchiffrée dans le rapport |
| GPO-004 | Scripts de logon/startup et fichiers dans SYSVOL/NETLOGON modifiables par des groupes larges (ACL NTFS via SMB) |
| GPO-005 | Identifiants en clair dans les scripts de NETLOGON (motifs `password=`, `net use … /user:`), avec un extrait masqué |
| GPO-006 | Paramètres de sécurité extraits de `GptTmpl.inf` et `Registry.pol` : signature LDAP, signature SMB, NTLM, LM hash, attribution de droits utilisateur |

### 5.4 HYB — synchronisation hybride Entra ID (côté local uniquement en v1)

| ID | Contrôle |
|---|---|
| HYB-001 | Détection d'Entra Connect / Cloud Sync : comptes `MSOL_*`, `Sync_*`, comptes de service AAD Connect |
| HYB-002 | Droits DCSync du compte connecteur (attendus, mais à signaler comme chemin critique) et appartenance à des groupes privilégiés (anormale) |
| HYB-003 | Serveur Entra Connect identifié, à traiter comme un actif de niveau 0 (renvoi vers Aplomb pour l'audit du poste) |
| HYB-004 | Seamless SSO : compte ordinateur `AZUREADSSOACC` et ancienneté de sa clé (`pwdLastSet` > 30 j) |
| HYB-005 | Délégations ou ACL sur `AZUREADSSOACC` |
| HYB-006 | Comptes privilégiés AD synchronisés (présence de `mS-DS-ConsistencyGuid` sur des comptes admin) |

La lecture côté tenant (Graph : rôles, accès conditionnel, MFA des admins) est **hors v1** (§ 9).

## 6. Rapport

- **Score par famille** (PRIV, HYG, GPO, HYB) et un score global, avec la même échelle et le même code couleur qu'Aplomb.
- **Top 10 des actions** classées par impact / effort.
- **Vue « chemins »** : pour chaque chemin d'élévation détecté, une chaîne lisible, par exemple *Domain Users → GenericWrite → OU Serveurs → GPO « Serveurs-Base » → s'applique à SRV-ERP*. Seuls les chemins à un ou deux sauts sont présentés. Trousseau n'est pas BloodHound et ne cherche pas à l'être.
- **Annexe inventaire** : DC, OU, nombre d'objets, GPO et leurs liens, approbations.
- Formats : HTML autonome (sans CDN), JSON (schéma versionné), Markdown.
- Langues : français et anglais.

## 7. Pont avec Aplomb

C'est ce qui différencie Trousseau des outils existants.

1. Une **table de correspondance** versionnée (`mapping/aplomb.yaml`) associe chaque contrôle Aplomb corrigeable par GPO au paramètre exact : chemin `Registry.pol`, section et clé de `GptTmpl.inf`, ou préférence GPP.
2. Trousseau **résout les GPO effectives** pour un ordinateur donné : `gPLink` de chaque OU parente, héritage, blocage, *Enforced* et filtrage de sécurité. Les filtres WMI sont signalés mais pas évalués.
3. Deux usages :
   - **Sans rapport Aplomb** : pour chaque contrôle Aplomb, Trousseau indique quelle GPO le règle déjà et sur quelles OU, ou qu'aucune GPO ne le couvre.
   - **Avec un JSON Aplomb importé** (`--aplomb rapport.json`) : pour chaque faille trouvée sur le poste, Trousseau indique la GPO qui devrait la corriger. Soit elle existe mais ne s'applique pas à ce poste (lien, filtrage, ordre), soit elle n'existe pas et il faut la créer dans telle OU.
4. Le rapport Aplomb pourra à terme afficher en retour « corrigeable par GPO : oui/non » à partir de la même table. La table vit dans le dépôt Trousseau, et Aplomb ne fait que la lire.

## 8. Architecture technique

- **Langage** : Go, comme Aplomb (binaire unique, sans dépendance, compilation croisée depuis la devbox Oracle).
- **LDAP** : `go-ldap/v3`, bind GSSAPI via SSPI (`alexbrainman/sspi`) avec les identifiants de la session Windows, en LDAP signé/scellé ou en LDAPS. Recherche paginée (contrôle 1.2.840.113556.1.4.319) et récupération par plage pour les gros groupes.
- **Descripteurs de sécurité** : parseur binaire maison (SD, ACL, ACE, ACE d'objet avec GUID de droits étendus), avec une table des GUID de schéma et de droits étendus résolue dynamiquement depuis `CN=Schema` et `CN=Extended-Rights`.
- **SYSVOL** : accès par chemin UNC natif, l'OS gérant l'authentification SMB, ce qui évite une pile SMB. Parseurs `Registry.pol` (format PReg), `GptTmpl.inf` (INI en UTF-16) et XML GPP.
- **Découverte** : domaine et DC via `DsGetDcName` (ou DNS `_ldap._tcp.dc._msdcs`), option `--dc` pour forcer un DC.
- **Moteur de règles** : chaque contrôle est une fonction Go déclarée dans un registre (ID, famille, sévérité, textes FR/EN, remédiation). Pas de DSL en v1.
- **Interface** : CLI d'abord (`trousseau audit`, `trousseau gpo-effectives <ordinateur>`, `trousseau export`). Une GUI Wails pourrait venir plus tard pour rester cohérent avec Scellé, Tamis et Relevé, mais ce n'est pas un livrable v1.
- **Cible v1** : Windows 10/11 et Server 2016+ joints au domaine. Pas de mode Linux ou hors domaine en v1.

### Arborescence prévue

```
trousseau/
├── cmd/trousseau/          # point d'entrée CLI
├── internal/
│   ├── ldapx/              # bind SSPI, pagination, plages, rootDSE
│   ├── secdesc/            # parseur SD/ACL/ACE + table des GUID
│   ├── sysvol/             # Registry.pol, GptTmpl.inf, GPP XML, ACL NTFS
│   ├── model/              # objets normalisés (User, Computer, Group, OU, GPO…)
│   ├── gporesolve/         # GPO effectives par OU/ordinateur
│   ├── checks/             # priv/, hyg/, gpo/, hyb/
│   ├── paths/              # chemins d'élévation 1–2 sauts
│   ├── aplomb/             # import JSON + mapping
│   └── report/             # HTML, JSON, Markdown, i18n
├── mapping/aplomb.yaml
├── docs/
└── testdata/               # exports LDIF anonymisés, SYSVOL d'exemple
```

## 9. Hors périmètre v1

- Toute écriture ou correction automatique : l'outil propose des commandes, sans les exécuter.
- Demande de tickets, cassage de hash, extraction de secrets.
- Côté tenant Entra ID : prévu en v2, avec une connexion device code en lecture seule (`Directory.Read.All`, `Policy.Read.All`) en option, pour les rôles admin, l'accès conditionnel et la MFA des comptes privilégiés.
- AD CS (modèles de certificats vulnérables, ESC1…) : prévu en v2, car c'est un gros chantier en soi, mais très demandé. → **Livré (pistes, 2026-12-04)** : famille TRS-PKI, cadrage `pistes/docs/cadrages/trousseau-fonctions.md` ; ESC6/7 non évaluables par LDAP, ESC8 à confirmer par Arpent.
- Export au format BloodHound : prévu en v2.
- Multi-forêt : en v1, uniquement le domaine du poste et les approbations listées.

## 10. Jalons

| Jalon | Contenu | Critère de fin |
|---|---|---|
| M0 | Bind SSPI, rootDSE, pagination, inventaire brut en JSON | Inventaire complet du lab avec un compte standard |
| M1 | Famille HYG + rapport HTML minimal | 14 contrôles HYG validés sur le lab |
| M2 | Parseur de SD + famille PRIV | ACL piégées du lab toutes détectées, sans faux positif sur un domaine propre |
| M3 | SYSVOL + famille GPO + résolution des GPO effectives | `gpo-effectives` identique à `gpresult` sur 3 postes témoins |
| M4 | Famille HYB | Entra Connect et Seamless SSO détectés sur un lab hybride |
| M5 | Pont Aplomb (mapping + import JSON) | Toutes les failles Aplomb corrigeables par GPO ont une correspondance |
| M6 | Chemins 1–2 sauts, score, FR/EN, finitions | Rapport relu, binaire signé, v1.0 publiée |

## 11. Environnement de test

- **Lab sur le Proxmox** : un DC Windows Server (version d'évaluation) + un poste client joint + un Server 2012 R2 volontairement obsolète.
- **Peuplement** : BadBlood pour un annuaire réaliste et désordonné. GOAD (*Game of Active Directory*) en complément pour des failles connues et documentées.
- **Hybride** : tenant Entra ID de développeur (s'il est disponible) + Entra Connect sur une VM dédiée.
- **Régression** : exports LDIF anonymisés et arborescences SYSVOL dans `testdata/`, rejoués en tests unitaires sans DC.

## 12. Paysage existant (à vérifier avant publication)

- **PingCastle** : la référence du score d'hygiène AD ; son modèle de licence est contraignant pour les prestataires.
- **Purple Knight** (Semperis) : gratuit, mais fermé.
- **BloodHound / SharpHound** : analyse de graphe très puissante, mais orientée attaque et lourde pour une PME.
- **ADRecon, Testimo** : scripts PowerShell, utiles mais peu portables et sans vision de remédiation.

**Ce qui distingue Trousseau** : open source (GPL-3.0 comme Aplomb), en français, avec un compte standard, sans action offensive, orienté remédiation, et surtout le pont GPO ↔ poste avec Aplomb.

## 13. Décisions à prendre

- [ ] Nom définitif : Trousseau (proposé), Charpente ou Filiation
- [x] Licence : GPL-3.0, alignée sur Aplomb ? → GPL-3.0 (LICENSE présent)
- [ ] Seuils par défaut (dormance 90 j, krbtgt 180 j) : en dur ou dans un fichier de profil ? → provisoirement : valeurs par défaut en dur, réglables par option (CLI) et dans l'interface
- [x] GUI Wails en v1.x ou CLI seulement ? → GUI Wails livrée dès la v1, dans le même exe que la CLI (2026-11-27)
- [ ] Table de correspondance Aplomb : dans Trousseau (proposé) ou dans un module partagé de la suite ? → provisoirement dans Trousseau (mapping/aplomb.yaml, embarquée)
- [ ] Lecture du tenant Entra ID : v2 optionnelle ou outil séparé ?
- [x] Lecture du tenant Entra ID → outil séparé de la suite Géomètre (Faîtage, nom provisoire, 2026-12-03).
- [x] Modèle par niveaux → famille TRS-TIER (2026-12-04) : niveau 0 = membres récursifs de Domain/Enterprise/Schema Admins et Administrators ; TIER-001 en information.
