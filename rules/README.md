# Règles de détection et de validation

Ce dossier contient les règles de détection et de validation de Tscan, sous
forme de fichiers YAML versionnés, conformément à la décision d'architecture
du chapitre 10 du cahier des charges (découplage moteur / règles / connaissances).

**Statut :** 55 règles YAML actives, accompagnées du manifeste versionné
`manifest.yaml` (empreintes SHA-256 et signature Ed25519 optionnelle, LOT-09) et
des catalogues de traduction `i18n/fr.yaml` et `i18n/en.yaml` (LOT-17).

Chaque règle définit :
- son identifiant stable (`RULE-*`), sa catégorie, sa gravité et sa version ;
- ses mots-clés de détection (`detection.keywords`) et sa méthode de validation ;
- ses checks déclaratifs éventuels (`checks:`) ;
- sa recommandation sourcée et ses références (`references:`) ;
- son score de confiance de base (`confidence.base_score`) et son bonus multi-sources.
