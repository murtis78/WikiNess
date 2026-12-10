# ADR-004 — Provenance des faits et projections

**10 décembre 2026 · Validé comme décision de conception au Gate 0**

## Décision

Séparer document source, révision immuable, observation typée et projection versionnée. Conserver les évaluations concurrentes et l’attribution historique inconnue.

## Conséquences

La projection peut être reconstruite, et ne suffit jamais comme historique de provenance. [Contrat associé](../v2/data-model.md)
