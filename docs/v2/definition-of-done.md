# Definition of Done transversale

Checklist validée au Gate 0, à renseigner pour chaque ticket. Joindre preuve, référence et date. Marquer chaque contrôle `PASS`, `FAIL`, `NON EXÉCUTÉ`, `BLOQUÉ` ou `N/A` justifié. Une preuve manquante sur un contrôle obligatoire laisse le ticket ouvert.

## Conception

- [ ] Spécification et périmètre validés.
- [ ] Critères d’acceptation mesurables.
- [ ] Dépendances et risques identifiés.
- [ ] ADR enregistré pour toute décision structurante.

## Implémentation

- [ ] Modifications dans le périmètre autorisé.
- [ ] Contrats historiques préservés ou versionnés avec migration documentée.
- [ ] Gestion des erreurs explicite.
- [ ] Provenance et intégrité conservées.

## Vérification

- [ ] Tests unitaires exécutés.
- [ ] Tests d’intégration exécutés.
- [ ] Tests négatifs exécutés.
- [ ] Tests de non-régression exécutés.
- [ ] CI Windows et Linux selon le périmètre.
- [ ] Couverture mesurée et porte de qualité applicable satisfaite.

## Sécurité

- [ ] Entrées externes validées.
- [ ] Journaux et exports expurgés des secrets.
- [ ] Dépendances et chaîne de build examinées.
- [ ] Consultation hors ligne vérifiée sans tentative réseau.

## Livraison

- [ ] Documentation, référence CLI et guides synchronisés.
- [ ] Preuves reproductibles.
- [ ] Rollback documenté et vérifié lorsque applicable.
- [ ] Commit et référence du ticket enregistrés.
- [ ] Revue contradictoire terminée.

Gate 0 vérifie les contrats, décisions, preuves AS-IS et conditions d’entrée. Gate 1 exige les preuves d’application de chaque ticket autorisé. La stable exige ensuite toutes les preuves F01–F07 et Q01–Q08, dont 90 % des lignes du cœur, 15 sources L5 et une exécution Windows native vérifiée. Le SBOM, les signatures et les contrôles d’installation complètent les critères de [release](release-strategy.md).
