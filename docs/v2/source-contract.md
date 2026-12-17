# Contrat d’adaptateur et de synchronisation

Contrat proposé WN-025 et WN-026. [Registre](source-registry.md) · [Sécurité](security-model.md)

| Surface | Contrat |
|---|---|
| Descripteur | `source_id`, `contract_version`, portée, capacités de delta, snapshot, conditionnel HTTP et retraits, budget, origine autorisée et règles de droits. |
| Entrée | Client de transport injecté, identité du flux, version, filtre et borne haute figée, révision ou ETag, curseur opaque précédent, taille de lot et signal d’annulation. Le moteur fournit la politique de validation, les secrets via transport et l’horloge UTC. |
| Sortie | Itérateur de lots bornés. Chaque lot annonce son checkpoint avant/après, sa catégorie delta ou snapshot, ses observations normalisées, ses retraits explicites, ses rejets et l’indicateur de fin. Un adaptateur ne choisit pas les valeurs canoniques et n’écrit pas dans SQLite. |
| Versions | Valider namespace, schéma amont et descripteur avant traitement. Un curseur est propre à une source, une portée, un contrat et une génération. Une modification incompatible le rend inexploitable et relance au dernier repère amont durable. |
| Idempotence | Clé unique (source, document, révision amont, empreinte normalisée). Un checkpoint avance avec le lot, les observations acceptées, les entrées de quarantaine vérifiées et leurs projections dans la même transaction. À l’exception de la trace d’exécution, un rejeu du lot reproduit le même état logique. |
| Instantanés | Figer la génération. Stocker l’avancement et les lots en attente sans changer la dernière vue complète lorsqu’une absence peut signifier un retrait. Valider manifeste, pagination et fin avant promotion et appliquer les retraits autorisés dans la transaction de publication. Les snapshots interrompus peuvent reprendre ou être écartés. |
| Reprise | Redémarrer à la dernière référence durable. Si le curseur expire, reprendre avec une fenêtre de chevauchement dédupliquée et les mêmes bornes, ou reconstruire un snapshot si le fournisseur l’exige. Un redémarrage ne déduit jamais son curseur de la date locale d’exécution. |

## États d’une exécution

`planned → running → succeeded | unchanged | partial | failed | interrupted`. `planned → skipped` si dépendance absente, droits non qualifiés ou source désactivée. Les transitions terminales enregistrent heure, compteurs, diagnostic, portée et dernier checkpoint validé. Une exécution reprise est liée à l’exécution initiale et possède son propre identifiant. Un processus mort est constaté sous le verrou du périmètre et clôturé en `interrupted`. `partial` indique qu’une portion valide est utilisable avec erreurs identifiées. Une promotion de snapshot exige une validation complète.

| Événement | Traitement |
|---|---|
| 403 ou 401 | Arrêter cette source avec `access_denied` ou `authentication_required`. Conserver les données antérieures. L’absence de preuve en ligne garde l’état de qualification précédent. |
| 429 | Respecter `Retry-After` dans le budget d’exécution. À épuisement, journaliser et garder le checkpoint. |
| 5xx, timeout ou erreur de transport | Backoff exponentiel avec jitter et plafond. Codes réessayables déclarés par source. Client et horloge simulables dans les tests. |
| Enregistrement invalide | Si l’identité, la pagination et le contrat global restent fiables, isoler un diagnostic expurgé, une empreinte et un identifiant. Si le lot est incohérent, abandonner la transaction sans avancer. |
| NVD indisponible | Continuer KEV. EPSS enrichit les CVE déjà disponibles localement. Les identifiants absents restent différés et comptabilisés. L’échec d’EPSS ou KEV conserve le dernier état et affiche la fraîcheur. |
| Source indisponible durablement | Permettre une désactivation explicite. Garder les données avec leur date et leur attribution. |

Rapporter le statut agrégé de `sync all`, les échecs partiels et les sources différées avec des codes documentés. Les journaux structurés locaux exposent durée, lots, enregistrements lus, importés, inchangés, invalides, rétractés, erreurs et ancienneté du dernier succès. Les événements contiennent identifiants de corrélation et codes stables. Aucun jeton ni payload externe n’y figure. [Contrat CLI](cli-contract.md)

## Essai interne WN-025 sur copies fictives

Le module interne `intake.apply_page` n'expose aucune commande ni transport. Fournisseur réservé, identifiants `demo-…`, portée et génération fixes par série, contrat 1, numérotation à partir de 1. Chaque page contient au plus 100 objets texte et sa sérialisation JSON ASCII est limitée à 2 000 000 caractères. Chaque élément exige document, révision, horodatage avec décalage et titre. Les identifiants documentaires relèvent du fournisseur, même entre portées.

- Une page suivante contiguë est validée dans la transaction du registre. La dernière page identique est sans effet. Un curseur invalide, une révision divergente ou une écriture refusée annule le lot. La projection est rafraîchie une seule fois.
- Une page delta accepte dix rejets au plus. Les cent derniers diagnostics distincts par portée et fournisseur sont conservés sans contenu brut, avec leur empreinte, leur position et leur exécution. Aucun plafond global de toutes les portées n'est démontré.
- Un instantané d'une page requiert le nombre annoncé de documents distincts et zéro rejet. Aucun retrait déduit. Ce contrôle ne valide pas de manifeste amont ni de reprise d'un instantané multipartite.
- La simulation de délai refuse les redirections, 401 et 403. Les délais après 429 et incidents transitoires sont bornés par les tentatives et le budget. Aucun appel réseau, aucune conclusion de conformité fournisseur.

WN-025 reste partiel. Les états d'échec durables hors transaction, la rétention globale, les retraits, l'orchestration et les transitions de reprise complètes restent à qualifier. Voir [ADR-009](../adr/ADR-009-synthetic-gates.md).
