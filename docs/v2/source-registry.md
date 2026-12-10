# Registre des sources

La qualification WN-022 du 10 décembre précise les droits par usage, les transports documentés pour EPSS et les conditions du miroir KEV. [Décisions par flux et pièces primaires](wn022-sources.md)

Contrat WN-022, WN-025 et WN-034. Les 25 fiches de la [PR nº 1](https://github.com/murtis78/WikiNess/pull/1) sont entrées dans la référence `6f91abe`. Préserver leur rendu et leur JSON historiques.

## Descripteur et état dynamique

| Champ | Type et règle |
|---|---|
| `source_id`, `name`, `provider`, `category` | Identifiant stable ASCII et libellés validés. Catégorie documentaire distincte de la famille de métrique : vulnérabilités, enrichissement, taxonomie, bulletin. |
| `homepage`, `documentation` | URL HTTPS officielle et référence du contrat du flux. |
| `license`, `redistribution_allowed` | Référence et version des conditions. Valeurs proposées : `allowed`, `restricted`, `forbidden`, `unverified`, avec périmètre et lien justificatif. L’état inconnu empêche d’embarquer ou redistribuer des données. |
| `integration_type`, `integration_status` | Format API, RSS, Git, CSAF, JSON, CSV ou manuel et état catalogue, planifié, expérimental ou stable. |
| `authentication_required`, `trust_level` | `none`, `optional` ou `required`, jamais le secret. Autorité déclarée par champ et justifiée par une preuve datée. |
| `schema_version`, `adapter.contract_version`, `adapter.capabilities` | Versions et capacités déclarées. Politique de retrait, budgets de débit, timeout, transport, taille et profondeur, destination et freshness SLA. |
| `last_successful_sync`, `last_error`, `records_count`, `data_freshness` | État SQLite par périmètre : dernier succès et diagnostic expurgé, compteur du dernier lot ou de l’instantané, couverture et ancienneté calculée avec la politique de source. En l’absence de succès l’état reste inconnu. |

Les descripteurs déclaratifs TOML et leur schéma évoluent par version. Les résultats dynamiques, la preuve de passage de niveau et les checkpoints résident dans SQLite. Une configuration locale peut désactiver une source sans changer sa maturité ni supprimer ses observations. Le registre distingue un paramètre activé, une source prête à l’emploi et une référence documentaire.

## Maturité et couverture

| Niveau de maturité | Preuve |
|---|---|
| L0 · Catalogued | Fiche avec origine et catégorie. |
| L1 · Qualified | Contrat, accès, autorité, droits, politique et budgets vérifiés. |
| L2 · Implemented | Adaptateur conforme au contrat, branché par le registre. |
| L3 · Tested | Tests, fixtures, reprise et cas négatifs passés. |
| L4 · Verified | Synchronisation réelle vérifiée sur l’origine officielle et preuve datée. |
| L5 · Correlated | L4 et intégration dans la projection canonique, preuves d’identité ou d’enrichissement, provenance et non-régression. |
| L6 · Stable | L5 et maintien opérationnel démontré : suivi de fraîcheur, reprise, dépendances maintenues et régression couverte. |

Pour conserver le vocabulaire produit antérieur, **catalogue / ingestion / corrélation** désigne la couverture fonctionnelle. Les paliers de preuve correspondent respectivement à L0, L4 et L5 de maturité. Les 15 sources de sortie stable sont distinctes et au moins L5. Les 50+ restent un objectif de développement. Afficher les comptes par famille. Un flux miroir, un format alternatif et une fiche de catalogue ne gonflent pas le total. La provenance et l’intégration attestée d’une taxonomie comme CWE ou CPE valent pour sa famille. Elles n’équivalent pas à un bulletin ou à un référentiel de vulnérabilités.

Candidats initiaux à qualifier dans l’ordre du plan : NVD, FIRST EPSS, CISA KEV, CVE List V5, OSV, GHSA, CISA Vulnrichment, EUVD, CWE, CPE Dictionary, MSRC, Red Hat, Debian, CERT-FR et Cisco PSIRT. Vulnerability-Lookup, CERT/CC et GCVE restent des pistes distinctes. Si un contrat empêche la qualification, justifier le remplacement et conserver le même seuil. Les droits historiques de NVD, EPSS et KEV seront enregistrés individuellement dans WN-022 avec source primaire et décision du mainteneur. Un HTTP 403 invalide une preuve de synchronisation réussie, indépendamment de la qualité du contrat.

## Pièces de qualification initiales

| Périmètre | État au 10 décembre 2026 | Preuve recherchée pour WN-022 |
|---|---|---|
| Code WikiNess | Droits sur le code original attestés par le titulaire. Apache-2.0 retenue. | Vérifier le périmètre de chaque artefact distribué. [Conformité](license-compliance.md) |
| NVD | Sonde API ponctuelle HTTP 200. Page des conditions spécifiques HTTP 403. | Conditions exactes du flux et droits des contenus tiers avant toute redistribution. [Conditions NVD](https://nvd.nist.gov/developers/terms-of-use) |
| FIRST EPSS | Documentation et sonde API HTTP 200. Justificatif exact de réutilisation à compléter. | Conditions et attribution du flux avant redistribution. [Données EPSS](https://www.first.org/epss/data) |
| CISA KEV | Flux direct HTTP 403. La licence CC0 du miroir officiel couvre la base KEV. | Vérifier l’accès du connecteur et conserver la provenance. [Licence du miroir](https://github.com/cisagov/kev-data/blob/develop/LICENSE) |
