# Stratégie de test — premier lot

Les résultats exécutés sont dans le [rapport Gate 0](verification-report.md). Les futurs tests d’implémentation sont décrits ici et dans le [plan](first-lot.md).

## Actifs reproductibles

- [Outil de preuve](evidence/baseline.py) et schémas SQLite historiques [initial](evidence/schema-0.1-initial.sql) et [tardif](evidence/schema-0.1-late.sql). Ils génèrent deux bases sur des données synthétiques, avec et sans les colonnes facultatives, sans ouvrir de base utilisateur.
- [Captures CLI main](evidence/cli-main.json), [captures PR nº 1](evidence/cli-pr1.json) et [corpus multisource](evidence/corpus.json) pour provenance, conflits, rétractations, ingestion et rendus. Les sorties historiques couvrent JSON, Markdown, non-correspondance et état des sources. Les cas cibles du corpus portent des identifiants de test et des résultats attendus.
- [DDL de conception](evidence/schema-v2-design.sql), exécutable sur une base temporaire. Cette maquette sert à vérifier des contraintes et FTS. Elle ne s’intègre pas au package et n’est pas une migration.

## Matrice CI proposée WN-021

| Runner | Python | Shell et preuves |
|---|---|---|
| Windows x64 | 3.11, 3.12 | PowerShell natif et suite pytest. Capture stdout/stderr UTF-8 dans un chemin Unicode et avec espaces. Chemin long explicite au-delà de 260 caractères avec configuration standard du runner ou diagnostic contrôlé si l’hôte refuse la fonctionnalité. Vérifier WAL, handles, verrou, restauration, FTS5 et lecture sans droits administrateur. |
| Ubuntu x64 | 3.11, 3.12 | Suite pytest, coverage, chemins Unicode, répertoire en lecture seule et socket interdit. |
| macOS | Quand la cible est qualifiée | Smoke du paquet Python, FTS5 et chemins natifs. |
| Windows x64 propre | Prototype puis release | VM sans Python ni WSL, compte standard, sans réseau pendant la consultation. Installer, exécuter, sauvegarder, mettre à jour et désinstaller le ZIP. |

Les tests d’adaptateur injectent le transport et l’horloge. Les preuves de synchronisation réelle sont datées, limitées et séparées des tests ordinaires. Inclure une panne 401/403/429/5xx, les réponses malformées, archives, dépassements de budget, redirections, secrets, quarantaine, reprise et retraits. Ajouter un contrôle en lecture seule avec sockets interdits pour toutes les routes de consultation.

## Portes qualité dès le cœur

WN-021 fixe la baseline de couverture et les rapports par module. Les tickets WN-023 à WN-026 exigent tests des branches nouvelles et critiques, stabilité des contrats historiques et absence de diminution de la couverture de lignes du cœur. Le jalon cœur avant nouveaux adaptateurs et la release stable exigent ≥ 90 % des lignes du cœur, avec le rapport de branches. Délimiter les modules de domaine, stockage, recherche, migration et import. Les exclusions sont documentées et relues.

Pour la migration, préparer un WAL avec transactions validées, un format non SQLite, une base future et des fixtures à index FTS incohérent. Injecter manque de place, concurrence, verrou Windows et arrêt à chaque frontière persistante. Comparer les résultats `search`, `show` et `stats` avant et après. Une répétition contrôle l’idempotence. Une vérification hors ligne contrôle les cibles après restauration.
