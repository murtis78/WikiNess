# WikiNess Windows x64 – prototype WN-035.01 de développement

Binaire sans signature. Réservé aux essais techniques hors connexion sur copie
de démonstration. Ne pas publier, migrer ni ouvrir de données personnelles.
La base demo.db contient une ligne fictive et aucune donnée de fournisseur.

Sous PowerShell, décompresser l'intégralité du ZIP dans un nouveau dossier
inscriptible, par exemple sous `$env:LOCALAPPDATA\WikiNess\dev`. Dans ce dossier,
tester une copie via un chemin explicite (le défaut historique de la CLI est
`~/.wikiness/wikiness.db`).

```powershell
$demo = Join-Path $env:TEMP ("WikiNess-" + [guid]::NewGuid() + ".db")
Copy-Item .\demo.db $demo
.\wikiness.exe --db $demo --json stats
```

Le total attendu est 1. Aucun import ni accès réseau requis. Pour désinstaller,
retirer le seul dossier de décompression. Conserver séparément les bases de
travail et sauvegardes. Les commandes db sont réservées aux copies de démonstration.

Voir LICENSE et NOTICE pour le code WikiNess, licenses pour les textes fournis
par Python et les paquets. Le SBOM externe inventorie les distributions de
l'environnement de build et les fichiers exacts du ZIP. L'examen des droits
des composants natifs et les signatures restent requis avant distribution.

## Reproduire et vérifier

Sur un poste de build Windows x64, à la racine d'un checkout propre, utiliser
CPython 3.12.10, PowerShell 7 et les étapes de .github/workflows/windows-dev.yml.
Le verrou cible les seules wheels Windows x64 utiles au prototype. Le nom
0.1.0 des paquets Python vient de la révision source. Le ZIP est identifié par
le commit. Le répertoire products doit être neuf.

Sur GitHub Actions, fournir un certificat RSA public DER en base64 via
workflow_dispatch lorsque le workflow est disponible sur la branche par défaut.
Avant cette intégration, une poussée de la branche dédiée ou d'intégration
déclenche le build sur présence de la ligne finale
`WN035-Recipient: <base64 DER public sur une ligne>` dans le message du commit.
Exemple de préparation avec OpenSSL 3, dans un répertoire privé hors dépôt
(la clé ne doit jamais être envoyée à GitHub).

```powershell
openssl req -x509 -newkey rsa:3072 -nodes -days 14 -keyout dev.key -out dev.crt -subj '/CN=WikiNess dev'
openssl x509 -in dev.crt -outform DER -out dev.der
[Convert]::ToBase64String([IO.File]::ReadAllBytes('dev.der'))
```

Récupérer l'artefact du SHA attendu sous sept jours. Seul products.cms est
versé dans Actions. Le déchiffrer hors dépôt dans un nouveau dossier.
Vérifier le manifeste contre les SHA-256 du journal Actions de ce même commit
avant d'utiliser les fichiers. Le chiffrement ne certifie pas la provenance.

```powershell
openssl cms -decrypt -binary -inform DER -in products.cms -inkey dev.key -out products.zip
if ($LASTEXITCODE) { throw 'Échec du déchiffrement' }
Expand-Archive products.zip products
Get-Content products/SHA256SUMS | ForEach-Object {
    $expected, $file = $_ -split '  ', 2
    if ((Get-FileHash -LiteralPath (Join-Path products $file)).Hash -ne $expected) {
        throw "Empreinte invalide $file"
    }
}
```

Pour la validation indépendante, transférer les produits vérifiés et le
script smoke.ps1 de la même révision en VM propre Windows x64 sans Python,
WSL ou réseau. En compte standard, lancer `./smoke.ps1 -Products products`
depuis PowerShell 7. Archiver la sortie, l'édition de Windows et la preuve du
type de compte. Le runner CI prééquipé ne qualifie pas cette étape.

## Essai de restauration WN-023

Sur le fichier de démonstration temporaire créé plus haut, arrêter les écritures avant l’essai. Conserver le répertoire de travail et les fichiers de sauvegarde. Ces commandes produisent uniquement des fichiers neufs sur un volume NTFS prenant en charge les liens physiques.

```powershell
.\wikiness.exe --db $demo db migrate --dry-run --output "$demo.v2"
$run = .\wikiness.exe --db $demo db migrate --output "$demo.v2" | ConvertFrom-Json
.\wikiness.exe --db "$demo.v2" db check
.\wikiness.exe db restore --from $run.backup --sha256 $run.backup_sha256 --output "$demo.restored"
.\wikiness.exe --db "$demo.restored" db check
```

La compatibilité d’écriture 0.1 est désactivée sur les copies V2. Une copie restaurée ne contient pas les changements postérieurs à la sauvegarde. Pour reprendre après interruption, conserver les mêmes chemins et ajouter `--resume` à la commande initiale sans `--dry-run`. En cas de divergence, conserver les fichiers et recommencer vers une autre destination. Le répertoire adjacent `.operation` contient des données de test et un manifeste local.
