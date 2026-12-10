# Matrice de conformité — code, dépendances et données

La qualification WN-022 du 10 décembre précise les droits par usage, les transports documentés pour EPSS et les conditions du miroir KEV. [Décisions par flux et pièces primaires](wn022-sources.md)

**10 décembre 2026 · WN-020 / WN-022 · Référence d’exécution `6f91abe0106697357fdca4e73120ab44990020cc`**

## Code original de WikiNess

| Contrôle | Constat et décision |
|---|---|
| Droits | Le titulaire a confirmé dans le chat du 10 décembre 2026 qu’il détient les droits sur le code original, sans exception connue. Les commits de la branche historique sont associés au compte GitHub du mainteneur. L’examen des fichiers suivis ne fait pas apparaître de licence préexistante sur le code original. L’historique Git corrobore la provenance des commits et l’attestation fonde la décision de licence. |
| Licence retenue | **Apache-2.0** pour le code original du projet. Le dossier contient le texte Apache officiel et une notice de portée. Le SHA-256 du texte est `cfc7749b96f63bd31c3c42b5c471bf756814053e847c10f3eb003417bc523d30`. [Apache-2.0](https://www.apache.org/licenses/LICENSE-2.0) |
| Limites du droit accordé | Les dépendances, les bases de tiers, les contenus référencés et les fixtures d’origine tierce conservent leurs propres termes. L’attestation du titulaire ne couvre pas les données amont ni d’autres contenus tiers. [Licence](../../LICENSE) · [Notice](../../NOTICE) |
| Application | Le texte est préparé sur la branche documentaire. L’alignement des métadonnées du paquet, le SBOM et les notices de l’artefact exact sont des contrôles de la distribution. |

## Dépendances Python vérifiées

Résolution de l’environnement ayant exécuté les tests post-intégration sous Python 3.12.14 Linux. Version conditionnelle Windows et dépendances de build observées dans les métadonnées des wheels téléchargées pour la revue. Les contraintes du projet permettent d’autres résolutions. Cet inventaire est rattaché à la baseline et devra être rejoué sur les artefacts Windows, wheels et sdists réellement distribués.

| Composant | Version observée | Périmètre | Licence déclarée ou texte de la wheel |
|---|---|---|---|
| httpx | 0.29.0 | Exécution directe | BSD-3-Clause |
| Rich | 15.0.0 | Exécution directe | MIT |
| Typer | 0.29.3 | Exécution directe | MIT |
| annotated-doc | 0.0.7 | Transitif d’exécution | MIT |
| annotated-types | 0.8.0 | Transitif d’exécution | MIT |
| anyio | 4.16.0 | Transitif d’exécution | MIT |
| certifi | 2026.11.20 | Transitif d’exécution | MPL-2.0 pour le bundle de certificats. Conserver la licence et la possibilité d’obtenir le contenu sous MPL. |
| h11 | 0.16.0 | Transitif d’exécution | MIT |
| httpcore | 1.0.9 | Transitif d’exécution | BSD-3-Clause |
| idna | 3.21 | Transitif d’exécution | BSD-3-Clause |
| markdown-it-py | 4.3.0 | Transitif d’exécution | MIT |
| mdurl | 0.1.2 | Transitif d’exécution | MIT |
| pydantic | 2.14.4 | Transitif d’exécution | MIT |
| pydantic-core | 2.50.5 | Transitif d’exécution | MIT pour le paquet. Vérifier les composants natifs de la wheel cible dans le SBOM. |
| Pygments | 2.21.0 | Transitif d’exécution et de test | BSD-2-Clause |
| shellingham | 1.5.4 | Transitif d’exécution | ISC |
| typing-inspection | 0.4.5 | Transitif d’exécution | MIT |
| typing-extensions | 4.16.0 | Transitif d’exécution | PSF-2.0 |
| colorama | 0.4.6 | Conditionnel Windows pour Typer et pytest, wheel inspectée | BSD-3-Clause. Résolution Windows effective à vérifier sur l’hôte. |
| pytest | 9.2.0 | Test direct | MIT |
| iniconfig | 2.3.1 | Test transitif | MIT |
| coverage | 7.18.0 | Mesure locale de vérification | Apache-2.0, conserver la notice si redistribué. |
| hatchling | 1.33.0 | Build direct | MIT |
| packaging | 26.4 | Transitif build et test | Apache-2.0 OR BSD-2-Clause |
| pathspec | 1.1.1 | Transitif build | MPL-2.0 |
| pluggy | 1.7.0 | Transitif build et test | MIT |
| tomlkit | 0.15.3 | Transitif build | MIT |
| trove-classifiers | 2026.9.21.13 | Transitif build | Apache-2.0 |

Pour une redistribution, garder licences et notices des composants effectivement embarqués. Les obligations MPL restent attachées aux fichiers couverts. Le build cible vérifiera séparément les binaires embarqués, notamment CPython, SQLite/FTS, OpenSSL, les composants natifs et le bootloader PyInstaller. Vérifier le texte et l’exception de distribution de la version PyInstaller retenue. L’extra historique `typer[all]` ne figure plus dans les métadonnées de la version résolue. L’installation et les tests observés réussissent. Une correction des contraintes de paquet doit être traitée avec les tests de distribution.

## Sources historiques et distribution des données

Les sondes HTTP se limitent à vérifier un accès ponctuel. Elles ne représentent ni la synchronisation WikiNess, ni la validation de la pagination, de la normalisation ou de la reprise.

| Source | Accès et usage | Attribution et redistribution | Disposition retenue |
|---|---|---|---|
| NVD | L’API officielle répond HTTP 200 sur une requête d’un résultat sans clé. La page des conditions spécifiques répond 403. La clé reste facultative pour le connecteur historique et le budget de requêtes dépend des conditions NVD. | La politique générale NIST autorise copie et distribution des informations publiques sauf contenus marqués, avec crédits appropriés. Les conditions API exactes et les droits des éléments de tiers par référence restent à vérifier. | Conserver la source pour qualification et import local dans son périmètre autorisé. Aucun snapshot NVD redistribué avant preuve des termes exacts. La synchronisation réelle reste à vérifier. [Politique NIST](https://www.nist.gov/copyrights-disclaimers) · [Conditions NVD](https://nvd.nist.gov/developers/terms-of-use) |
| FIRST EPSS | L’API FIRST répond HTTP 200 sur une requête d’un résultat. La documentation des scores et les conditions du site sont accessibles. | La documentation du dépôt mentionne CC BY 4.0, mais la page FIRST vérifiée et l’archive de scores qu’elle référence ne fournissent pas, dans les éléments examinés, un texte de licence propre au flux exact. Préserver provenance FIRST et date. | Import local selon les conditions applicables. Exclure les scores et archives EPSS des artefacts jusqu’à preuve de redistribution et d’attribution exacte. [Données FIRST](https://www.first.org/epss/data) · [Conditions](https://www.first.org/about/policies/terms) · [Archive référencée](https://github.com/empiricalsec/epss_scores) |
| CISA KEV | Le flux direct configuré répond HTTP 403. Le dépôt miroir officiel est accessible et CISA l’identifie comme miroir de ses fichiers. | Le fichier de licence du miroir applique explicitement **CC0-1.0** à la base KEV. Les contenus des liens tiers restent soumis à leurs propres conditions. Logos DHS/CISA et toute représentation d’un endossement restent exclus. | Droits de la base attestés par le miroir. Garder source et version du catalogue. Le flux direct reste bloqué depuis le cloud et aucun basculement de connecteur n’a été effectué. [Licence CISA KEV](https://github.com/cisagov/kev-data/blob/develop/LICENSE) · [Miroir officiel](https://github.com/cisagov/kev-data) |
| Signal communautaire historique | Métadonnées de licence GitHub de la source communautaire consultées. Le périmètre 2.0 reste documentaire et défensif. | Licence CC0-1.0 annoncée au niveau du dépôt de métadonnées. Elle ne s’étend pas aux dépôts tiers référencés. | Préserver le contrat du score historique. Exclure les flux de contenu et fixtures non qualifiés des artefacts. Aucune nouvelle capacité de collecte. |
| Catalogue et candidats 2.0 | 25 références documentaires livrées sur `main`. Les autres sources passent par le registre et un ticket de qualification. | Une URL catalogue n’ouvre aucun droit de réutilisation des contenus liés. Statut de redistribution inconnu par défaut. | **Aucune source comptée L5** sur la base de cette vérification. Pas de flux tiers embarqué par défaut. [Registre](source-registry.md) |

## Contrôle bloquant pour les artefacts

Le périmètre distribué par défaut contient le logiciel, ses avis de dépendances, la documentation et, si nécessaire, des données synthétiques attribuées au projet. Les fichiers d’extraits amont de `tests/fixtures`, les caches et les bases locales ne font pas partie de ce périmètre. WN-035.02 vérifiera le contenu du sdist, de la wheel et du ZIP. Un dossier de droits et un manifeste par source sont requis avant d’ajouter un snapshot réel. Les statuts d’accès ou de redistribution ouverts ci-dessus restent des restrictions explicites du plan Gate 1 et de la release.
