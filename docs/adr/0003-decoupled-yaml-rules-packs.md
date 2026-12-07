# ADR-0003 — Découplage moteur / règles YAML et packs signés

- **Statut :** Accepté
- **Date :** 2026-12-07
- **Auteurs :** Équipe Tscan

## Contexte
L'ajout de nouvelles règles de détection, de recommandations ou de traductions ne doit pas obliger à modifier le cœur du moteur Python, et l'intégrité des packs de règles chargés hors-ligne doit être vérifiable.

## Décision
Définir les règles de détection, métadonnées, recommandations et références sous forme de fichiers YAML versionnés dans `rules/` (avec catalogues `rules/i18n/fr.yaml` et `en.yaml`), indexés dans `rules/manifest.yaml` avec empreintes SHA-256 et signature Ed25519 vérifiable sans dépendance externe (`src/tscan_core/rule_engine/packs.py`).

## Conséquences
- **Positives :** auditabilité des règles, mise à jour incrémentale des connaissances, support multilingue propre.
- **Contraintes :** la cohérence entre les règles YAML et les modules de détection Python doit être vérifiée automatiquement en CI (`scripts/check_docs_consistency.py`).
- **Invariants concernés :** I1, I8.
