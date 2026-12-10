# ADR-002 — SQLite et FTS5

**10 décembre 2026 · Validé comme décision de conception au Gate 0**

## Décision

Garder une base portable et une projection FTS5 externe avec mise à jour transactionnelle. Migrer à côté avec sauvegarde validée et restauration explicite.

## Conséquences

Pas de serveur à opérer. Exiger un benchmark Windows et des preuves de publication et restauration. [Contrat associé](../v2/migration-strategy.md)
