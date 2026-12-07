# ADR-0001 — Modèle pivot SQLite et traçabilité unifiée

- **Statut :** Accepté
- **Date :** 2026-12-07
- **Auteurs :** Équipe Tscan

## Contexte
Tscan doit agréger des constats provenant à la fois de scanners externes (Nuclei, ZAP, Nessus, OpenVAS, Burp, SARIF, Acunetix, DefectDojo) et de son propre moteur de scan actif, tout en restant utilisable hors-ligne sur un poste d'analyste sans serveur externe.

## Décision
Unifier toutes les origines dans un modèle relationnel pivot SQLAlchemy (`Scan`, `Finding`, `Evidence`, `StatusHistory`) stocké par défaut dans SQLite (mode WAL, migrations additives idempotentes dans `src/tscan_core/db.py`).

## Conséquences
- **Positives :** déploiement zéro-configuration, corrélation inter-sources homogène, historique complet des décisions.
- **Contraintes :** les évolutions multi-utilisateurs futures nécessiteront des migrations versionnées (Alembic) et éventuellement PostgreSQL.
- **Invariants concernés :** I1 (traçabilité), I8 (fonctionnement hors-ligne).
