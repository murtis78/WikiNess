# ADR-001 — Local-first et CLI-first

**10 décembre 2026 · Validé comme décision de conception au Gate 0**

## Décision

Garder un monolithe modulaire autonome avec Typer et consultation SQLite hors ligne. Une API locale, MCP et une TUI pourront réutiliser un service de consultation facultatif.

## Conséquences

Séparer synchronisation et lecture. Aucun daemon ni réseau obligatoire. Le choix produit CLI autonome, monolithe modulaire et interfaces facultatives a été confirmé. [Contrat associé](../v2/sdd.md)
