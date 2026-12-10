# ADR-005 — Synchronisation et checkpoints atomiques

**10 décembre 2026 · Validé comme décision de conception au Gate 0**

## Décision

Rendre lots, projections et checkpoints transactionnels. Figer les snapshots, isoler les erreurs et reprendre au dernier point d’une même portée.

## Conséquences

Demander une preuve de rejeu et éviter tout retrait déduit d’un snapshot incomplet. [Contrat associé](../v2/source-contract.md)
