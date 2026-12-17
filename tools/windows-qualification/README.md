# WN-035.01 — Essai privé du portable Windows x64

Le ZIP de développement contient un exécutable **non signé** et une démonstration
SQLite à une ligne fictive. Le script autonome PowerShell 7.4+ x64 utilise
uniquement une copie de cette démonstration. Il ne propose aucun paramètre de
base de données, aucune installation, aucun import et aucune synchronisation.

| Mode | Ce que le résultat établit |
|---|---|
| `Inspect` (défaut) | Intégrité et inventaire du paquet, sans lancer le binaire. Possible sous Linux. |
| `Smoke` | Même contrôle puis douze commandes sur un Windows x64 de test, y compris un runner prééquipé. Aucune qualification du poste. |
| `VM` | Contrôles supplémentaires du poste avant l'essai. Le dossier de preuve requiert aussi les vérifications humaines ci-dessous. |

## Préparer une VM propre

1. Préparer une VM jetable Windows x64 avec PowerShell 7.4+ x64, un volume
   local NTFS inscriptible et un **compte local standard**, hors du groupe
   Administrateurs. Utiliser un profil neuf sans données utilisateur, sans
   Python installé, lanceur Python, WSL ni distribution Linux. Vérifier aussi
   les fonctionnalités Windows, applications installées, autres profils et
   outils portables. L'interpréteur embarqué du paquet fait partie du test.
2. Désactiver les partages et le presse-papiers de l'hyperviseur, déconnecter
   toutes les cartes réseau virtuelles et conserver cet état pendant tout le
   test. Conserver les protections Windows et la politique PowerShell. En cas
   de blocage, consigner le diagnostic et interrompre l'essai. N'accorder
   aucune élévation ni exception.
3. Créer un snapshot avant d'introduire l'archive et le kit. Noter hors VM son
   identifiant, la version de l'image, le compte standard, l'inventaire et
   l'isolation réseau, avec des captures expurgées des données personnelles.
   Préparer sur support hors ligne approuvé le ZIP extérieur intact, le script,
   leurs empreintes obtenues indépendamment et le relevé des produits de la CI.
   Copier localement dans un chemin court et privé, par exemple sous
   `$env:LOCALAPPDATA\WN035`. Retirer le support avant l'exécution.
4. Dans ce répertoire, ouvrir `pwsh -NoProfile` en compte standard. Comparer
   les empreintes avec la référence de confiance **avant** de lancer le script.
   Un SHA-256 atteste une correspondance d'octets. Il ne signe pas le logiciel.

## Référence vérifiée pour le contrôle d'intégrité

Révision `8aa89dbb14d599c6f2ba719672a8f5b54c6186bf`, paquet
`WikiNess-dev-8aa89db-Windows-x64.zip`. Les valeurs ci-dessous permettent
la comparaison avec le relevé de construction de cette révision.

| Élément | SHA-256 |
|---|---|
| ZIP extérieur | `297cf68f33ddc0f51ea96968bc8d46da2f1ad3eb88f8321bd0ad65fdb1165597` |
| ZIP portable | `5b37e651dcfad429172c04a811edee11ddbf7dd7b79525e25336b790d6839e11` |
| Wheel | `0307cc6d9543fb1c43f62ac8b5417dd96ac12847664025a7d87d6e69b42b1994` |
| Archive source | `360294744887f1f319de52856654910b4986521e7de1477b6ce4d1653e85cf96` |
| SBOM CycloneDX 1.6 | `a41804977f41858d09711ac3fad4480c5caa0bc757b0db4123dbf36412085ff6` |
| wikiness.exe | `fb4244a9c628ff6800aa9fcff154001e83d0a13ac7c461a0ba515bf3ff93d819` |
| demo.db | `3665cd3080fab198fd3c39def87cb36ce915f299f6526dbed3a9cfbf148ee5fd` |

Le script vérifie les quatre entrées de `SHA256SUMS`, le commit du SBOM,
l'inventaire exact du ZIP portable et chaque SHA-256 déclaré. Cette révision
compte 124 fichiers, dont 39 sous `licenses/`. Les contrôles incluent le type
PE x64 et la présence de `LICENSE`, `NOTICE`, `DEVELOPMENT.md` et de la licence
CPython. L'analyse juridique des licences et la validation complète du schéma
CycloneDX restent des opérations distinctes.

## Exécuter

```powershell
$zip = '.\WikiNess-dev-8aa89db-Windows-x64.zip'
Get-FileHash -LiteralPath $zip, '.\Invoke-Qualification.ps1' -Algorithm SHA256
```

Après comparaison, choisir **une** commande et un dossier de rapport neuf.

```powershell
# Inventaire seul
.\Invoke-Qualification.ps1 -Archive $zip -ReportDirectory .\inventaire

# Runner Windows jetable, hors qualification VM
.\Invoke-Qualification.ps1 -Archive $zip -Mode Smoke -ReportDirectory .\essai
```

Pour la VM uniquement, confirmer la liste de préparation et saisir l'identifiant
réel du snapshot. L'option `-AttestCleanVM` engage l'opérateur sur ces conditions.

```powershell
$id = Read-Host "Identifiant du snapshot"
.\Invoke-Qualification.ps1 -Archive $zip -Mode VM -AttestCleanVM -SnapshotId $id -ReportDirectory .\preuve
$LASTEXITCODE
Get-Content -LiteralPath .\preuve\report.json -Raw | ConvertFrom-Json
```

Pour une nouvelle construction autorisée, indiquer son ZIP extérieur et ajouter
`-ExpectedSha256` avec les 64 chiffres hexadécimaux transmis séparément par le
responsable de construction. Ne jamais dériver cette référence du ZIP reçu.
Le même format et la même démonstration sont requis. Une modification de
`demo.db` impose une nouvelle revue du kit.

## Lire les preuves

Le rapport `report.json` sépare `declared` (attestation et snapshot) et
`measured` (système et processus). En mode VM, le script contrôle le groupe
Administrateurs et l'élévation, les indicateurs CI, les interfaces actives
hors boucle locale, le PATH et les clés Python, l'état CIM de la fonctionnalité
WSL, le paquet WSL et la clé des distributions du compte. Il ne lance ni
Python ni WSL. Un alias Python ambigu, un état WSL inconnu ou une sonde
indisponible empêchent la validation. Ces sondes ponctuelles ne prouvent ni
la propreté de l'image, ni l'absence de tout outil portable, ni l'isolement
continu. Joindre les preuves de l'hyperviseur et de l'inventaire.

Le journal `journal.log` donne les étapes UTC. `commands` fournit les codes
attendus et obtenus et les durées, avec une limite de 60 s par processus.
Chaque invocation reçoit `--db` explicitement. Les modes d'exécution vérifient
les résultats suivants.

| Étape | Critère |
|---|---|
| `stats` en texte et JSON | Chemin avec espaces, accents et 東京 en UTF-8. Total de 1. |
| Base absente et option invalide | Codes 1 et 2, diagnostic sur stderr, aucune création de base. |
| `db check` | Intégrité SQLite, clés étrangères et contrôle de contenu FTS5 effectué par la CLI sur copie temporaire. États successifs `late`, `v2`, `late`. |
| `db migrate` | Simulation sans cible, puis publication vers un nouveau fichier, SHA-256 de la sauvegarde et de la V2 vérifiés. |
| `db restore` | Restauration vers un troisième fichier avec SHA-256 explicite. Statistiques identiques aux trois étapes. Sauvegarde, copie source, démo et ZIP inchangés. |

Exiger le code global 0, `stage=complete`, `cleaned=true` et, pour la VM,
`vmEvidence=true`, douze commandes et le dossier humain complet. En cas
d'échec, le code global vaut 1. Consulter `stage`, `error` et le journal.
Un dossier déjà présent, une interruption ou une politique bloquante peuvent
empêcher la production du rapport. Toute preuve manquante invalide l'essai.
Aucun résultat n'autorise à lui seul une distribution ou une migration réelle.

## Nettoyage et retour arrière

Le script efface en fin d'essai le seul sous-dossier temporaire
`Essai été 東京`, sauvegardes et manifestes de test inclus. En cas d'échec,
conserver les traces, contrôler les éventuels chemins privés avant export
et noter toute alerte de protection. Exporter sur support approuvé uniquement
les preuves et leurs empreintes. Arrêter la VM, restaurer le snapshot et
consigner hors VM le résultat du retour arrière, même après un succès.
En cas de nettoyage incomplet ou d'interruption, ce retour arrière est le
moyen de supprimer les restes du test. Repartir d'un snapshot propre pour
chaque nouvelle tentative.

## Vérifier le kit hors VM

Sous PowerShell 7.4+, le test de contrat utilise le ZIP extérieur de référence,
contrôle les refus sur des copies altérées et vérifie la préservation des
preuves. Aucun exécutable du ZIP n'est lancé.

```powershell
.\Test-Qualification.ps1 -Archive $zip -Results .\tests-neufs
```
