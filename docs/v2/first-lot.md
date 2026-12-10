# Premier lot reproductible — plan de travail et dry-run

**Préparation Gate 0 · Mise en œuvre conditionnée à la décision de passage**

[Revue](architecture-review.md) · [Backlog](backlog.md) · [DoD](definition-of-done.md) · [Résultats](verification-report.md)

## WN-020 — fixer le point de départ

Après décision concernant la PR nº 1, relever le SHA complet de la référence et comparer les fichiers de l’audit. Refaire les tests, les sorties CLI machine et la vérification hors réseau sur une archive du commit exact. Noter le hash et les résultats dans les preuves du ticket. Le worktree de conception local sert aux documents. Il ne constitue pas un SHA produit post-intégration.

## WN-021 et WN-022 — baselines, CI et droits

| Sous-lot | Fichiers ou preuves prévus | Conditions de sortie |
|---|---|---|
| WN-021 / non-régression | Fixtures reproduites depuis les deux schémas 0.1. Tests ciblés dans `tests/test_storage.py`, `tests/test_cli.py` et les suites d’ingestion. Figer sorties JSON et Markdown, code pour une fiche manquante, contrat de recherche et lecture hors réseau. | Le cas perte NVD/KEV est démontré. Toute correction 0.1 se limite au périmètre approuvé, par exemple préserver la liste de sources connues avec déduplication. L’attribution par observation relève du modèle V2. Comparer les contrats d’appel sur la référence finale. |
| WN-021 / plateforme et mesures | Étendre `.github/workflows/ci.yml` à Windows/Linux. Ajouter scénario PowerShell, UTF-8, sockets interdits, protections de lecture et rapport de couverture. | Python 3.11/3.12 vérifiés par hôte, baseline enregistrée, répertoire et fichiers utilisateur intacts. Couverture et mesures publiées avec périmètre. |
| WN-022 / droits | Plan de licence code et registre des flux historiques avec sources primaires, liens, dates, validation du mainteneur et droits par usage. | Décision du titulaire des droits pour Apache-2.0 ou autre licence, et conditions NVD/EPSS/KEV justifiées par périmètre. |

Le prototype WN-035.01 peut démarrer après WN-021. Il éprouve le paquet x64 sur Windows et fournit une preuve technique séparée.

## WN-023 à WN-026 — lot cœur après validation

| Ordre | Détail et preuve de sortie |
|---|---|
| WN-023 | Éprouver le DDL sur base temporaire, compléter la migration dans stockage/maintenance, tester interruptions et restauration. Utiliser une nouvelle destination et les fixtures avec/sans colonnes. Vérifier WAL, FTS, espace, permissions, futur schéma et handles Windows. |
| WN-024 | Introduire observations, projections et résolveur. Tester les cas P01/I01–I03 du corpus, journal de fusion, preuve rétractée et traçabilité des CVSS concurrents. |
| WN-025 | Introduire le contrat registre, checkpoint et diagnostics et simuler les transports. Tester S01–S04, 403/429/5xx, concurrence, reprise, sorties de quarantaine et rétention. |
| WN-026 | Rebrancher NVD, EPSS et KEV et démontrer la compatibilité puis la synchronisation qualifiée. Respecter les preuves de droits. Analyser les échecs par source et vérifier le comportement de dépendance EPSS sur les CVE locales. |

Au terme du lot cœur, l’original est récupérable, les observations restent attribuées, les tests Windows et Linux sont verts et le seuil du cœur est attesté avant les nouveaux adaptateurs. Les objectifs de sources et la distribution stable ont leurs propres jalons.

## Dry-run reproductible de la préparation

Depuis la racine d’une archive du SHA vérifié, installer les dépendances de test dans un environnement isolé. `DOSSIER_PREUVES` désigne le répertoire absolu `docs/v2/evidence` de la branche de conception. Produire les sorties dans un dossier temporaire, puis les comparer aux captures du SHA correspondant. Pour la PR nº 1, ajouter `--catalog` à la commande de capture.

```bash
python -m coverage run --branch --source=wikiness -m pytest -q
python -m coverage json -o coverage.json
PYTHONPATH="$PWD/src" python "$DOSSIER_PREUVES/baseline.py" capture
PYTHONPATH="$PWD/src" python "$DOSSIER_PREUVES/baseline.py" provenance
python "$DOSSIER_PREUVES/baseline.py" fixtures --output "$DOSSIER_TEMP/fixtures"
PYTHONPATH="$PWD/src" python "$DOSSIER_PREUVES/baseline.py" bench --rows 25000
```

Sous PowerShell, définir `$env:PYTHONPATH` au dossier `src` de l’archive, créer un chemin temporaire Unicode et utiliser les mêmes commandes Python. Les sondes de migration et de synchronisation V2 du [corpus](evidence/corpus.json) restent à réaliser sur leur code d’implémentation. Les cibles des dry-runs sont des bases synthétiques isolées, et le rollback attendu repose sur la préservation des sources et la publication après vérification.

## Référence opérationnelle figée

La PR nº 1 a été intégrée sur approbation au SHA `6f91abe0106697357fdca4e73120ab44990020cc`. Le design local a été avancé à cette référence et les captures post-intégration ont été rejouées. Utiliser ce SHA pour le dry-run d’entrée et conserver la [preuve post-intégration](evidence/cli-post-integration.json).

| Ordre après autorisation Gate 1 | Travail à appliquer | Frontière et arrêt contrôlé |
|---|---|---|
| 1 · WN-021 | Refaire les preuves 0.1, ajouter le workflow Windows/Linux et les tests ABI/FTS, UTF-8 et chemins. Utiliser les fixtures générées et patterns CLI capturés. | Un job rouge ou un contrat CLI différent suspend le lot. La base utilisateur et le schéma historique restent hors du dry-run. |
| 2 · WN-021 / provenance | Reproduire sur la fixture le score NVD conservé avec provenance perdue. Préparer l’assertion de non-régression et proposer un correctif 0.1 compatible dans un patch distinct. | Soumettre la correction de production à l’autorisation d’application. L’attribution par observation et le schéma V2 restent WN-023/WN-024. |
| 3 · WN-035.01 | Prototyper le packaging Windows x64 après la CI. Tester le binaire en VM, sans Python ni WSL. | Le build seul fournit une preuve d’empaquetage. L’exécution native, SQLite/FTS et PowerShell doivent être observés séparément. |
| 4 · WN-023–026 | Préparer plan/dry-run pour schéma V2, migration/restauration, identité réversible et synchronisation. Les cas du corpus couvrent interruptions, concurrence, rétractations, quarantaine et rejeu. | Appliquer seulement après revue et autorisation par ticket. Arrêter sur incohérence d’intégrité, preuve de reprise manquante ou droits de flux non qualifiés. |

Les contrôles de redistribution ouverts restent dans WN-022. Le code distribué et ses données éventuelles suivent deux décisions distinctes. Les artefacts de test ou de release ne doivent embarquer aucune donnée amont non qualifiée. [Matrice de conformité](license-compliance.md)
