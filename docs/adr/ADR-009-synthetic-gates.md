# ADR-009 — Distinguer preuve technique et habilitation des sources

15 décembre 2026 · proposition soumise à revue avec la branche de développement

Le graphe de réception de 37 tickets reste applicable. WN-022 porte sur les droits des fournisseurs. Son absence interdit de qualifier ces fournisseurs ou de les activer dans le nouveau moteur. Elle n'empêche pas de vérifier les transactions d'une base temporaire dépourvue de données de tiers.

| Incrément de travail | Préconditions techniques | Condition supplémentaire pour la réception |
|---|---|---|
| WN-025 local | WN-023 et WN-024, formats fictifs, aucune connexion | WN-022, cycle complet du contrat de synchronisation |
| WN-034 local | WN-021, WN-023, tables de suivi de WN-025 | WN-025 complet et diagnostics natifs |
| WN-026 à 031 | Dépendances du backlog pour chaque adaptateur | Droits d'accès, attribution, conservation, budgets puis synchronisation vérifiée séparément par source |
| WN-032 et 033 | Conserver les dépendances des projections et formats | Validation des jeux, des droits d'export et des contrats |
| WN-035.01 | WN-021, artefact lié à son commit | Essai sur VM propre sous compte standard |
| WN-035.02 à 039 | Inchangées | Aucune publication sans qualification et autorisation |

La preuve sur données fictives ne modifie aucun niveau de maturité. Une permission d'accès n'autorise ni redistribution ni commercialisation. Le contrôle final exige les quinze L5, les seuils de couverture et les autres critères de la [Definition of Done](../v2/definition-of-done.md). Un échec de qualification ne dégrade pas les protections du moteur local. Pour revenir au découpage précédent, cesser les essais anticipés, sans transformation du schéma ni des curseurs de production.
