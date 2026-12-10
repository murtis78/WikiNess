# Rapport de vérification — Gate 0

**10 décembre 2026 · [Revue](architecture-review.md) · [Audit](audit-as-is.md) · [Protocole](benchmark-protocol.md)**

## Références et exécutions

| Référence | État observé | Suite réexécutée |
|---|---|---|
| `main@bd4e62110218add4922f2e7f471e1053eef161ca` | SHA distant et local vérifiés. | **115 PASS**, 2 avertissements historiques `datetime.utcnow()`. |
| PR nº 1 à `364c633c134449ad9d30f5f4e5804f169a8f2e6d` | Head approuvé et fusionné. | **117 PASS** sur archive locale, 2 avertissements identiques. Quatre checks GitHub réussis pour push et PR, sous Linux en Python 3.11 et 3.12. |
| `main@6f91abe0106697357fdca4e73120ab44990020cc` | SHA de fusion confirmé avec GitHub et Git. Arbre identique au head approuvé. | **117 PASS**, 2 avertissements historiques. Les captures CLI et la couverture sont identiques à celles du head de la PR. CI post-intégration verte sur Python 3.11 et 3.12 sous Linux. |
| `codex/wikiness-2-design` | Base Git avancée par fast-forward au SHA intégré en conservant les documents locaux. | Les preuves d’exécution sont tirées d’archives des SHA, indépendantes du dossier de conception. |

Les suites locales ont tourné sous Linux x86-64, Python 3.12.14, SQLite 3.53.1, avec Coverage.py 7.18.0 et mesure de branches activée. La CI post-intégration est attachée au SHA de fusion. [PR nº 1](https://github.com/murtis78/WikiNess/pull/1) · [CI post-intégration](https://github.com/murtis78/WikiNess/actions/runs/48548206745)

| Périmètre | Main | PR nº 1 |
|---|---|---|
| Package, lignes | 467 / 576 · 81,1 % | 491 / 605 · 81,2 % |
| Package, branches | 104 / 156 · 66,7 % | 105 / 160 · 65,6 % |
| Cœur historique, lignes | 273 / 317 · 86,1 % | 273 / 317 · 86,1 % |
| Cœur historique, branches | 69 / 94 · 73,4 % | 69 / 94 · 73,4 % |

Le cœur historique compte modèles, stockage, recherche, score et adaptateurs. La garde des 90 % proposée concerne les lignes du cœur, dont le périmètre s’étendra avec domaine et migration. [Comptes et périmètre](evidence/coverage.json)

## Mesures AS-IS

Mesure de `main` sur corpus synthétique de 25 000 CVE. Hôte Cloud Linux avec trois CPU visibles. Les processus CLI sont relancés à chaque mesure, avec un cache OS non purgé. RSS indique le pic du pilote et le pic maximal observé parmi ses processus enfants. Ces mesures serviront de point de départ à une comparaison sur le poste Windows de référence.

| Mesure | Résultat observé |
|---|---|
| Recherche chaude · 200 appels | P50 2,992 ms · P95 3,417 ms |
| Nouveau processus et affichage de l’aide · 30 lancements | P50 119,863 ms · P95 147,818 ms |
| Recherche CLI JSON de bout en bout · 30 lancements | P50 151,729 ms · P95 163,161 ms |
| Mémoire haute | Pilote 21 496 KiB · maximum enfant 29 092 KiB |
| SQLite ouvert pour consultation | Fichier principal 5 992 448 octets · WAL 0 · SHM 32 768 octets |

[Résultats machine](evidence/benchmark-main.json) · [Commandes de reproduction](first-lot.md)

## Contrôles de preuve et limites

| Contrôle | Statut |
|---|---|
| Contrats CLI communs et catalogue intégré | **PASS**. JSON, Markdown, code historique pour fiche absente et catalogue ont été capturés avec ouverture des sockets interdite. Le fichier post-intégration est identique à la capture du SHA approuvé. [Capture](evidence/cli-post-integration.json) |
| Fixtures SQLite historiques | **PASS** pour la génération des deux variantes 0.1, accès SQLite en lecture seule et contrôle d’intégrité. |
| Maquette du modèle physique | **PASS** pour création temporaire, contraintes d’unicité, de source, de portée, de bornes CVSS, de provenance et opérations FTS d’insertion, mise à jour et suppression sur les cas contrôlés. Les invariants d’identité interlignes seront testés dans la couche d’écriture. |
| Revue du backlog et liens | **PASS** pour la référence des 15 exigences dans les deux sens, la résolution des liens locaux et le DAG de dépendances. |
| Provenance NVD/KEV sur l’implémentation actuelle | **FAIL** historique confirmé par un rejeu sur le SHA de main. Le score NVD survit, mais seule CISA KEV reste dans la liste des sources. WN-021 puis WN-024 traitent la perte et l’attribution. [Preuve machine](evidence/provenance-main.json) |
| Synchronisation réelle NVD, EPSS et KEV | **NON EXÉCUTÉE** dans ce lot. Les sondes API NVD et EPSS répondent 200. Le flux direct KEV répond 403. Les sondes d’accès n’attestent aucun import. [Conformité](license-compliance.md) |
| Migrations, interruptions, restauration et conflits V2 | **NON EXÉCUTÉS** sur le moteur V2. Cas, maquette et preuves à exécuter sont préparés. |
| CI et binaire Windows natifs, P95 représentatif | **NON EXÉCUTÉS** ici. La CI observée est Linux. |
| Licence du code et intégration de la PR | **Décisions attestées** sur le code original et sur le head de la PR nº 1. Les droits des dépendances et des données relèvent des périmètres séparés de la [matrice de conformité](license-compliance.md). |

La commande `python docs/v2/evidence/verify_gate0.py` contrôle les contrats capturés, les schémas de test et la traçabilité. Le code WikiNess, le schéma SQLite de production et le pipeline n’ont pas changé.
