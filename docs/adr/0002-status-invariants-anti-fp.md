# ADR-0002 — Invariants de statut et démarche anti-faux-positifs

- **Statut :** Accepté
- **Date :** 2026-12-07
- **Auteurs :** Équipe Tscan

## Contexte
Les scanners automatisés génèrent un volume élevé de faux positifs (pages génériques 200 / soft-404, redirections vers login, challenges WAF, réflexions non exécutables). À l'inverse, une suppression silencieuse ou un classement automatique définitif en `false_positive` ferait perdre des vulnérabilités réelles ou la confiance de l'analyste.

## Décision
1. **Séparation stricte** : le moteur de scan et de corrélation ne pose jamais automatiquement les statuts `confirmed` ou `false_positive` (réservés à l'analyste via `status.py::change_status`).
2. **Abstention documentée** : les sondes ambiguës (soft-404, challenge WAF, redirection auth, réflexion non exécutable, non-reproduction RF-23, contradiction technologique ou mémoire d'empreinte) sont conservées en `potential_false_positive` avec preuve explicite.

## Conséquences
- **Positives :** réduction mesurable du bruit sans faux négatifs silencieux, auditabilité complète.
- **Contraintes :** requiert une sentinelle anti soft-404 calibrée par scan et par préfixe de chemin.
- **Invariants concernés :** I3, I4, I6, I7, I10.
