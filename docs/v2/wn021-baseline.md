# WN-021 — contrats historiques et contrôles de plateforme

**Le rejeu du 10 décembre 2026 reproduit 117 tests réussis, la perte de provenance NVD/KEV et un défaut de consultation sur support en lecture seule.** Produit `6f91abe0106697357fdca4e73120ab44990020cc`, protocole et fixtures de conception `54c514ec430d3dc66ca36e6c4e7d6f66f27e5363`. La comparaison Git des sources, de la configuration de paquet et de la suite historique entre ces deux références est vide. [Mesures du rejeu Linux](evidence/gate1/baseline-linux.json) · [Contrats CLI attendus](evidence/cli-post-integration.json)

## Rejeu sur la référence intégrée

Deux exécutions sur des archives neuves ont utilisé Python 3.12.14 et SQLite 3.53.1 sous Linux x86-64. Un filtre seccomp a refusé la création de sockets, y compris dans les processus enfants. Les 117 tests réussissent avec deux avertissements pour `datetime.utcnow()`. Le cœur historique couvre 273/317 lignes et 69/94 branches. Le paquet couvre 491/605 lignes et 105/160 branches. Les neuf captures historiques sont identiques octet pour octet, empreinte SHA-256 `59a29604f0c723939cca2205c20f0d740fbceab0e996bb70c4211a33b7c26b6f`. [Protocole reproductible](first-lot.md) · [Calcul du périmètre](evidence/coverage.json)

| 25 000 CVE synthétiques sur Linux | P95, premier passage | P95, second passage | Échantillons par passage |
|---|---:|---:|---:|
| Recherche chaude dans le processus | 5,698 ms | 4,034 ms | 200 |
| Démarrage avec affichage de l’aide | 183,323 ms | 159,293 ms | 30 |
| Recherche JSON par un nouveau processus CLI | 218,076 ms | 206,002 ms | 30 |

Le fichier SQLite principal occupe 5 992 448 octets. Le second passage mesure un RSS maximal de 21 460 Kio pour le pilote et 29 016 Kio pour les processus enfants. Q02 attend encore son corpus représentatif et une mesure sur le poste Windows de référence. [Protocole et seuil](benchmark-protocol.md) · [Second passage](evidence/gate1/benchmark-repeat.json)

## Deux limites reproduites sur copies synthétiques

- Après l’upsert NVD puis KEV, le score 6,0 subsiste, le titre devient celui de KEV et `sources` contient uniquement `CISA_KEV`. La reproduction établit la perte du fournisseur connu. La traçabilité du score et du titre jusqu’aux observations relève de WN-024. [Résultat brut](evidence/gate1/baseline-linux.json)
- Sur des copies des deux schémas 0.1 initialement en mode journal `delete`, `search`, `show`, `prioritize` et `stats` tentent d’écrire. Sous Linux, dans un répertoire 0555 avec une base 0444 et un utilisateur non privilégié, chacune retourne 1. En répertoire inscriptible, la consultation active WAL et étend le schéma initial. La commande `sources` retourne 0 et préserve les fichiers dans les deux cas. Tester le mode journal initial et les fichiers auxiliaires est nécessaire pour qualifier la lecture seule. [Résultats par route et par schéma](evidence/gate1/readonly-linux.tsv) · [Contrat de maintenance](migration-strategy.md)

## Contrôles de l’incrément

Le workflow exécute la suite avec couverture des branches sur Windows x64 et Ubuntu x64 pour Python 3.11 et 3.12. Chaque job écrit un rapport distinct pour les lignes et les branches du cœur et du paquet. Le smoke lance la commande installée, ouvre une base synthétique dans un chemin Unicode, interroge FTS5 et vérifie Markdown, stdout, stderr et les codes de sortie. Le chemin long a sa propre mesure. Sous Windows, PowerShell lance le programme. Lire le résultat et les avertissements du job sur le SHA examiné. Le prototype exécutable sans Python, la migration et la restauration ont leurs propres critères. [Workflow](../../.github/workflows/ci.yml) · [Exécutions de la branche](https://github.com/murtis78/WikiNess/actions/workflows/ci.yml?query=branch%3Acodex%2Fwikiness-gate1-evidence)

WN-021 couvre F02, F06, Q01, Q02, Q03, Q05 et Q06 au niveau des contrats historiques et des contrôles de plateforme. WN-022 documente F03, F07, Q07 et Q08 au niveau des trois sources historiques. Les statuts d’implémentation se vérifient par ticket et par invariant. La référence GATE 0 conserve sa matrice de conception. [Matrice](traceability-matrix.md) · [Qualification WN-022](wn022-sources.md) · [Definition of Done](definition-of-done.md)
