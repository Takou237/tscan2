"""Export Markdown du rapport de sécurité.

Format texte simple, lisible tel quel dans un terminal ou une issue :
alternative à l'export HTML (RF-29). Le contenu n'est pas échappé (le
Markdown est un format texte), mais les caractères de contrôle sont
neutralisés pour éviter les fuites de formatage.
"""

from __future__ import annotations

from tscan_core.i18n import t
from tscan_core.reporting import SEVERITY_LABEL, SEVERITY_ORDER, STATUS_LABEL, Report

_SEVERITY_RANK = {sev: i for i, sev in enumerate(SEVERITY_ORDER)}


def render_markdown(report: Report) -> str:
    """Rend un rapport au format Markdown."""
    lang = getattr(report, "lang", "fr") or "fr"
    lines = [
        f"# {t('report.title', lang=lang)}",
        "",
        f"- {t('report.generated_at', lang=lang)} : {report.generated_at}",
        f"- {t('report.total_findings', lang=lang)} : {report.total_findings} ({len(report.targets)} {t('report.target_section', lang=lang).lower()}(s))",
        "",
    ]
    if getattr(report, "has_unsafe_scans", False):
        lines += [
            "> **⚠ Avertissement (ES-03) :** Ce rapport inclut au moins un scan exécuté en mode "
            "potentiellement destructif (`safe_mode=False`, requêtes POST/PUT/DELETE autorisées dans le périmètre).",
            "",
        ]
    lines += [
        f"## {t('report.executive_summary', lang=lang)}",
        "",
        f"### {t('report.by_severity', lang=lang)}",
        "",
        f"| {t('report.severity', lang=lang)} | # |",
        "| --- | ---: |",
    ]

    severities = sorted(
        report.overall_severity_counts.items(), key=lambda kv: _SEVERITY_RANK.get(kv[0], 99)
    )
    for sev_key, sev_count in severities:
        sev_label = t(f"sev.{sev_key}", lang=lang) if lang != "fr" else SEVERITY_LABEL.get(sev_key, sev_key)
        lines.append(f"| {sev_label} | {sev_count} |")

    lines += ["", f"### {t('report.by_status', lang=lang)}", "", f"| {t('report.status', lang=lang)} | # |", "| --- | ---: |"]

    statuses = sorted(
        report.overall_status_counts.items(),
        key=lambda kv: (kv[0] == "confirmed", kv[0]),
    )
    for sta_key, sta_count in statuses:
        sta_label = STATUS_LABEL.get(sta_key, sta_key)
        lines.append(f"| {sta_label} | {sta_count} |")

    # Bilan « méthodologie anti-faux positifs » (P5) : preuves d'exécution
    # de la sentinelle anti soft-404 (P2) et des verdicts différentiels
    # (P1). Affiché une fois par cible qui a un scan actif récent.
    for target in report.targets:
        _render_anti_fp(lines, target)

    for target in report.targets:
        lines += [
            "",
            f"## Cible : {target.target}",
            "",
            f"{len(target.findings)} résultat(s) :",
        ]
        if target.diff_summary:
            d = target.diff_summary
            c = d.get("counts") or {}
            lines += [
                "",
                f"### Évolution depuis le dernier scan (#{d.get('scan_a_id')} → #{d.get('scan_b_id')})",
                "",
                (
                    f"- Nouveaux : {c.get('new', 0)} | Réouverts : {c.get('reopened', 0)} | "
                    f"Corrigés : {c.get('fixed', 0)} | Statut modifié : {c.get('status_changed', 0)} | "
                    f"Gravité modifiée : {c.get('severity_changed', 0)} | Persistants : {c.get('persisting', 0)}"
                ),
            ]
        ordered_findings = sorted(
            target.findings,
            key=lambda f: (_SEVERITY_RANK.get(f.severity, 99), -(f.risk_score or 0.0)),
        )
        groups: dict[tuple, list] = {}
        for f in ordered_findings:
            gkey = (f.title, f.category, f.severity, f.status)
            groups.setdefault(gkey, []).append(f)

        for group in groups.values():
            f = group[0]
            score = f"{f.confidence_score:.2f}" if f.confidence_score is not None else "—"
            risk_part = ""
            if f.risk_score is not None:
                band = f" ({f.risk_band})" if f.risk_band else ""
                sla = f" [SLA: {f.sla_status}]" if f.sla_status else ""
                risk_part = f" — Risque : {f.risk_score:.1f}/100{band}{sla}"
            kev_part = " **[CISA KEV]**" if f.in_kev else ""
            epss_part = ""
            if f.epss_score is not None:
                pct = f" ({f.epss_percentile * 100:.0f}e pct)" if f.epss_percentile is not None else ""
                dt = f", maj {f.epss_date}" if f.epss_date else ""
                epss_part = f" — EPSS : {f.epss_score:.3f}{pct}{dt}"
            inst_suffix = f" ({len(group)} instances)" if len(group) > 1 else ""
            lines += [
                "",
                f"### #{f.id} — {f.title}{kev_part}{inst_suffix}",
                "",
                (
                    f"- Gravité : **{SEVERITY_LABEL.get(f.severity, f.severity).upper()}** "
                    f"— Statut : {STATUS_LABEL.get(f.status.value, f.status.value)} — Score : {score}{risk_part}{epss_part}"
                ),
                f"- Catégorie : {f.category}",
            ]
            if len(f.corroborated_sources) > 1:
                lines.append(f"- Sources corroborantes : {', '.join(f.corroborated_sources)}")
            if f.corroboration_status:
                if f.corroboration_status == "contradicted":
                    corrob_label = "Contredit (potentiel faux positif)"
                elif f.corroboration_status == "not_reproduced":
                    corrob_label = "Non reproduit (à revoir en priorité)"
                else:
                    corrob_label = f.corroboration_status
                lines.append(f"- Corroboration : {corrob_label}")
            locations = list(dict.fromkeys(item.matched_at for item in group if item.matched_at))
            if len(locations) == 1:
                lines.append(f"- Emplacement : `{locations[0]}`")
            elif len(locations) > 1:
                lines.append(f"- Emplacements ({len(locations)}) :")
                lines.extend(f"  - `{loc}`" for loc in locations)
            if f.external_id:
                lines.append(f"- Identifiant externe : `{f.external_id}`")
            if f.description:
                lines += ["", f.description]
            if f.score_explanation:
                lines += ["", "*Explication du score :*"]
                lines += [f"  - {line}" for line in f.score_explanation]
            if f.evidences:
                lines += ["", "*Preuves :*"]
                lines += [f"  - `{e}`" for e in f.evidences]
            if f.recommendation:
                lines += ["", "*Recommandation :*", "", f.recommendation]
            if f.references or f.cwe_links:
                lines += ["", "*Sources vérifiables :*"]
                lines += [f"  - {url}" for url in f.references + f.cwe_links]
            if f.status_history:
                lines += ["", "*Historique du statut :*"]
                lines += [f"  - {h}" for h in f.status_history]

    if getattr(report, "fp_stats", None):
        lines += [
            "",
            "## Annexe statistique — Taux de faux positifs par règle",
            "",
            "| Règle | Revus | Confirmés | Faux positifs | Taux FP | IC Wilson 95 % |",
            "| --- | ---: | ---: | ---: | ---: | ---: |",
        ]
        for r in report.fp_stats:
            rate_txt = f"{r['fp_rate'] * 100:.1f}%" if r.get("fp_rate") is not None else "—"
            ci_txt = (
                f"[{r['wilson_low'] * 100:.1f}%, {r['wilson_high'] * 100:.1f}%]"
                if r.get("wilson_low") is not None and r.get("wilson_high") is not None
                else "—"
            )
            lines.append(
                f"| {r['key']} | {r['reviewed_count']} | {r['confirmed_count']} | "
                f"{r['false_positive_count']} | {rate_txt} | {ci_txt} |"
            )

    lines += [
        "",
        "---",
        "",
        "*Politique de preuves (LOT-06) : captures d'écran opt-in (Playwright `[capture]`), secrets HTTP masqués (`[REDACTED]`) dans les exports HAR 1.2, rétention par défaut de 90 jours.*",
    ]
    return "\n".join(lines) + "\n"


def _render_anti_fp(lines: list[str], target) -> None:
    """Ajoute la section anti-faux positifs (P5) d'une cible, si disponible."""
    anti_fp = getattr(target, "anti_fp", None) or {}
    if not anti_fp:
        return
    lines += [
        "",
        f"### Méthodologie anti-faux positifs — {target.target}",
        "",
        (
            "Contrôles négatifs exécutés par le moteur pendant le dernier scan actif "
            "(un constat n'est produit que si la réponse se distingue du bruit de fond) :"
        ),
        "",
    ]
    sentinelle = anti_fp.get("sentinelle")
    if sentinelle:
        status = sentinelle.get("status_code")
        status_text = str(status) if status is not None else "échec réseau (non conclusif)"
        lines.append(
            f"- Sentinelle anti soft-404 exécutée : `{sentinelle.get('url')}` "
            f"-> {status_text} (P2)"
        )
    stats = anti_fp.get("anti_fp") or {}
    abstained = stats.get("sondes_ecartees") or []
    if abstained:
        lines.append(f"- Sondes écartées comme bruit de fond : **{len(abstained)}**")
        for entry in abstained[:5]:
            lines.append(
                f"  - `{entry.get('url', '')}` ({entry.get('famille', '')}) — "
                f"{entry.get('raison', '')}"
            )
        if len(abstained) > 5:
            lines.append(f"  - … et {len(abstained) - 5} autre(s)")
    differentials = stats.get("differentielles_validees") or {}
    if differentials:
        detail = ", ".join(f"{famille} : {n}" for famille, n in sorted(differentials.items()))
        lines.append(
            f"- Analyses différentielles validées (baseline / rupture / corrigée, P1) : {detail}"
        )
    if not sentinelle and not abstained and not differentials:
        lines.pop(0)  # aucune information exploitable : pas de section vide