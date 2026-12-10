"""Re-vérification active non destructive des constats de scan (RF-23).

Phase de seconde observation du scan actif : une fois les détections
persistées (statut ``Probable``), ce module re-évalue chaque constat. Seul un
fait reproduit conserve le statut ``Probable`` ; tout constat qui n'est pas
re-vérifié avec succès devient ``potentiel_faux_positif`` pour revue humaine.
Le module ne se substitue jamais à la décision de l'analyste (RF-12) :

- fait décisif **reproduit** par une nouvelle requête -> score renforcé
  (plafonné à 0,85) mais statut inchangé (``Probable``) : le moteur ne
  confirme jamais, « Confirmée » est un verdict humain ;
- fait décisif **non reproduit** ou re-vérification impossible -> statut
  ``potentiel_faux_positif`` et score réduit, pour revue analytique prioritaire
  (comme la confiance « Low » de ZAP) ; l'échec de sonde est également tracé.

La re-vérification réutilise les familles de détection déjà implémentées
(``tscan_core.scan.detections`` et ``tscan_core.scan.checks``) : aucune
logique de test n'est dupliquée ici.
"""

from __future__ import annotations

import json
import re
from datetime import datetime
from urllib.parse import urlparse

import httpx
from sqlalchemy.orm import Session

from tscan_core.knowledge_base.update_manager import lookup_component
from tscan_core.models import Evidence, EvidenceType, Finding, FindingStatus, Scan
from tscan_core.recon import fingerprint
from tscan_core.recon.client import ReconError, RootResponse, fetch_url
from tscan_core.recon.fingerprint import load_technologies
from tscan_core.recon.tls import TlsProbeError, probe_tls
from tscan_core.rule_engine.loader import load_rules
from tscan_core.rule_engine.schema import RuleDefinition
from tscan_core.scan.checks import evaluate_rule_checks, is_path_exposed
from tscan_core.scan.config import ScanConfig
from tscan_core.scan.detections import (
    big_redirect,
    check_deadline,
    cmd_injection,
    cookies,
    cors,
    csp,
    csrf,
    directory_listing,
    header_injection,
    header_notset,
    modern_web_app,
    open_redirect,
    path_traversal,
    permissions_policy,
    security_headers,
    sensitive_files,
    sqli,
    sri,
    ssrf,
    ssti,
    timestamp,
    tls_weak,
    waf,
    weak_hash,
    xdomain_js,
    xss,
    zap_passive,
)
from tscan_core.scan.progress import notify
from tscan_core.status import AUTOMATIC_ACTOR, change_status

# Cadence de re-vérification : une sonde qui échoue n'a pas besoin de la
# politique robuste de reconnaissance (3 tentatives, backoff exponentiel,
# timeout 10 s ≈ 35 s par échec). Cible bloquante en fin de scan = des dizaines
# de re-vérifications : on réduit à 1 tentative / timeout 5 s (ES-02).
_REVERIFY_KWARGS = {"max_retries": 1, "backoff": 0.2, "timeout": 5.0}

# La re-vérification (RF-23) ajuste la confiance sans jamais CONFIRMER : le
# moteur plafonne volontairement son score (0,85) sous le seuil de la décision
# humaine (0,95) pour que le statut « Confirmée » reste la signature de
# l'analyste (RF-12).
REVERIFY_BOOST = 0.10
REVERIFY_CAP = 0.85
REVERIFY_PENALTY = 0.15
PFP_FLOOR = 0.30

NOT_REVERIFIED_REASON = (
    "Re-vérification active non destructive (RF-23) non concluante : constat "
    "placé en potentiel faux positif pour revue analytique."
)


def reverify_active_findings(
    session: Session,
    scan: Scan,
    config: ScanConfig,
    client,
    observations: dict,
    started_at: datetime,
    on_event=None,
) -> dict:
    """Re-vérifie la confiance des constats du scan (RF-23), sans confirmer.

    Retourne ``{"reproduced": n, "potential_false_positives": m, "probe_errors": k}``.

    Ajustement de confiance (ZAP-like) :
    - fait reproduit -> score renforcé (plafonné à 0,85), statut inchangé
      (``Probable`` : seule l'analyste confirme, RF-12) ;
    - fait non reproduit, famille non re-vérifiable ou sonde en échec -> statut
      ``potentiel_faux_positif``, score réduit, historique tracé ;
    - seule une re-vérification positive laisse le constat ``Probable``.

    Ne lève jamais ``ReconError``.
    """
    candidates = (
        session.query(Finding)
        .filter(Finding.scan_id == scan.id, Finding.status == FindingStatus.PROBABLE)
        .all()
    )
    if not candidates:
        return {"reproduced": 0, "potential_false_positives": 0, "probe_errors": 0}

    rules = {rule.id: rule for rule in load_rules()}
    cache: dict = {}
    reproduced = 0
    potential_false_positives = 0
    probe_errors = 0

    for finding in candidates:
        check_deadline(config, started_at)
        if finding.confidence_score is None:
            # Filet de sécurité : tout constat doit avoir un score de base.
            rule = rules.get(finding.rule_id)
            base = rule.confidence_base if rule else 0.5
            finding.confidence_score = base
            if rule is not None:
                finding.score_explanation = _base_score_explanation(rule)

        notify(on_event, "confirm", f"Re-vérification de « {finding.title} »…", None)
        try:
            ok = _one(session, finding, config, client, observations, rules, cache, on_event)
        except ReconError as exc:
            observations.setdefault("confirmations", {})[finding.id] = str(exc)
            probe_errors += 1
            _flag_potential_false_positive(
                session,
                finding,
                detail=(
                    "La sonde de re-vérification a échoué avant de pouvoir "
                    f"reproduire le fait ({exc})."
                ),
            )
            potential_false_positives += 1
            notify(on_event, "confirm", f"Sonde échouée pour « {finding.title} »", None)
            continue

        if ok:
            _reward(session, finding)
            reproduced += 1
            notify(
                on_event,
                "confirm",
                f"« {finding.title} » — fait reproduit, score renforcé",
                None,
            )
        else:
            _flag_potential_false_positive(session, finding)
            potential_false_positives += 1
            notify(
                on_event,
                "confirm",
                f"« {finding.title} » — non re-vérifié, potentiel faux positif",
                None,
            )
    if reproduced:
        observations["reproduced"] = reproduced
    if potential_false_positives:
        observations["potential_false_positives"] = potential_false_positives
    if probe_errors:
        observations["probe_errors"] = probe_errors

    return {
        "reproduced": reproduced,
        "potential_false_positives": potential_false_positives,
        "probe_errors": probe_errors,
    }


def _one(
    session: Session,
    finding: Finding,
    config: ScanConfig,
    client,
    observations: dict,
    rules: dict[str, RuleDefinition],
    cache: dict,
    on_event=None,
) -> bool:
    """Re-observation du constat : True si le fait décisif est toujours observé.

    Aucun effet de bord sur le score ni le statut : la décision de renforcer
    (``_reward``) ou de signaler un potentiel faux positif (``_flag_...``)
    revient à l'appelant.

    Deux stratégies :
    - **Ré-observation précise** (familles à charge rejouable, RF-23) : quand
      le constat porte un `probe_info` (URL de re-sonde + signal décisif), on
      rejoue EXACTEMENT la charge qui avait produit le constat et on vérifie
      que le signal caractéristique se reproduit.
    - **Ré-observation de famille** (repli historique) : sinon, on ré-exécute
      la famille entière sur un périmètre restreint. Dans les deux cas, une
      non-reproduction est classée en potentiel faux positif par la politique
      de validation stricte.
    """
    probe_info = _probe_info_of(finding)
    if probe_info is not None:
        return _precise_reobserve(
            session, finding, config, client, probe_info, cache, on_event, rules
        )

    runner = _CODE_RUNNERS.get(finding.rule_id)
    if runner is not None:
        _ensure_matched_page_cached(finding, config, client, cache)
        fresh_keys = runner(config, client, observations, cache, on_event)
        return _match_key(finding.matched_at) in fresh_keys

    rule = rules.get(finding.rule_id)
    if rule is None:
        return False  # règle disparue entre-temps : aucune re-observation possible

    if finding.rule_id == "RULE-MISCONFIG-001":
        check = _check_by_id(rule, finding.check_id)
        header = (check.get("header") or "").strip().lower()
        root = _fresh_root(config, client, cache, on_event)
        return header not in root.headers

    if finding.rule_id == "RULE-CLICKJACKING-001":
        root = _fresh_root(config, client, cache, on_event)
        return bool(evaluate_rule_checks(rule, root))

    if finding.rule_id == "RULE-BAC-001":
        check = _check_by_id(rule, finding.check_id)
        path = check.get("path")
        if not isinstance(path, str) or not path.startswith("/"):
            return False
        page = _page_path(config, client, cache, path, on_event)
        calibration, token = _calibration_path(config, client, cache, on_event)
        # Même sémantique qu'à la détection (checks.py) : une redirection
        # vers une page de login (ex : /wp-admin/ -> /wp-login.php) est une
        # protection, pas une reproduction de l'exposition ; un 200
        # indiscernable de la sentinelle anti soft-404 ne prouve rien.
        if is_path_exposed(page, calibration, token):
            return True
        if calibration is not None:
            session.add(
                Evidence(
                    finding_id=finding.id,
                    evidence_type=EvidenceType.NOTE,
                    content_text=(
                        "Re-vérification : le 200 de la ressource est indiscernable "
                        "de la sentinelle anti soft-404 (page générique de la cible) : "
                        "le fait décisif n'est pas démontrable — revue analytique requise."
                    ),
                )
            )
        return False

    if finding.rule_id == "RULE-VULNCOMP-001":
        return _component_reproduced(session, finding, config, client, cache)

    return False  # famille inconnue


def _probe_info_of(finding: Finding) -> dict | None:
    """Décode le `probe_info` d'un constat (sérialisé en `probe_json`)."""
    if not finding.probe_json:
        return None
    try:
        value = json.loads(finding.probe_json)
        return value if isinstance(value, dict) else None
    except json.JSONDecodeError:
        return None


def _precise_reobserve(
    session: Session,
    finding: Finding,
    config: ScanConfig,
    client,
    probe_info: dict,
    cache: dict,
    on_event,
    rules: dict[str, RuleDefinition],
) -> bool:
    """Rejoue la charge exacte du constat et vérifie que le signal se reproduit.

    `session`/`rules` sont passés pour les variantes qui relèvent d'une
    ré-observation indirecte (composants) ; la plupart des familles n'en ont
    pas besoin.
    """
    del session, rules
    request_url = probe_info.get("request_url")
    if not isinstance(request_url, str) or not request_url:
        return False

    headers = probe_info.get("headers")
    if isinstance(headers, dict):
        headers = {str(k): str(v) for k, v in headers.items()}
    else:
        headers = None

    signal_type = probe_info.get("signal_type")
    follow_redirects = signal_type != "open_redirect"
    headers_key = tuple(sorted(headers.items())) if headers else ()
    cache_key = ("_precise_get", request_url, follow_redirects, headers_key)
    cached = cache.get(cache_key)
    if cached is not None:
        if isinstance(cached, ReconError):
            raise cached
        page = cached
    else:
        try:
            if not follow_redirects:
                # Ne pas suivre la redirection vers un domaine externe fictif (.invalid).
                with httpx.Client(
                    follow_redirects=False, timeout=_REVERIFY_KWARGS["timeout"]
                ) as redirect_client:
                    page = fetch_url(redirect_client, request_url, headers=headers, **_REVERIFY_KWARGS)
            else:
                page = fetch_url(client, request_url, headers=headers, **_REVERIFY_KWARGS)
        except ReconError as exc:
            cache[cache_key] = exc
            raise
        cache[cache_key] = page
        notify(on_event, "confirm", f"GET {request_url} -> {page.status_code}", None)

    signals = probe_info.get("signals")
    if isinstance(signals, list) and signals:
        ok = all(_recheck_signal(sig, page) for sig in signals)
    elif signal_type is None:
        return False
    else:
        ok = _recheck_special(signal_type, probe_info, page)

    if not ok:
        return False

    differential = probe_info.get("differential")
    if isinstance(differential, dict) and signal_type == "body_marker":
        return _recheck_differential(differential, probe_info, client, headers, on_event)
    return True


def _recheck_differential(
    differential: dict,
    probe_info: dict,
    client,
    headers: dict[str, str] | None,
    on_event,
) -> bool:
    """Re-vérifie les contrôles négatifs différentiels (baseline et charge corrigée)."""
    marker = str(probe_info.get("signal_value") or "").lower()
    if not marker:
        return True

    for key in ("baseline_url", "corrected_url"):
        url = differential.get(key)
        if not isinstance(url, str) or not url:
            continue
        resp = fetch_url(client, url, headers=headers, **_REVERIFY_KWARGS)
        notify(on_event, "confirm", f"GET {url} -> {resp.status_code} ({key})", None)
        if resp.body and marker in resp.body.lower():
            return False
    return True


def _recheck_signal(signal: dict, page) -> bool:
    """Vérifie un signal élémentaire contre la réponse rejouée."""
    stype = signal.get("type")
    value = signal.get("value")
    if stype == "status":
        return page.status_code == value
    if stype == "status_in":
        return page.status_code in value
    if stype == "body_marker":
        return str(value).lower() in page.body.lower()
    if stype == "body_contains":
        return str(value) in page.body
    if stype == "body_regex":
        try:
            return bool(re.search(str(value), page.body))
        except re.error:
            return False
    return True  # type inconnu : ne pas conclure à un faux positif


def _recheck_special(signal_type: str, probe_info: dict, page) -> bool:
    """Ré-observation des signaux de famille spécifiques (non génériques).

    ``header_absent`` (P7) : le constat porte sur l'ABSENCE d'un en-tête
    (ex. Permissions-Policy) ; le fait est reproduit si l'en-tête est
    toujours absent de la réponse fraîche.
    """
    if signal_type == "header_absent":
        header = str(probe_info.get("signal_value") or "").strip().lower()
        if not header:
            return False
        return header not in page.headers

    if signal_type == "cors_permissive":
        # CORS : re-sonde avec l'en-tête Origin de test et vérifie la violation.
        from tscan_core.scan.detections.cors import _is_permissive

        return page.headers.get("access-control-allow-origin") is not None and _is_permissive(page)

    if signal_type == "open_redirect":
        # Redirection ouverte : la réponse doit encore rediriger vers un hôte externe.
        from tscan_core.scan.detections.open_redirect import (
            _redirects_outside,
            urlparse,
        )

        target_host = urlparse(probe_info.get("request_url", "")).netloc
        status = page.status_code
        if status not in (300, 301, 302, 303, 307, 308):
            return False
        location = page.headers.get("location", "")
        return _redirects_outside(location, target_host)

    if signal_type == "header_injection_marker":
        # Injection de header : le marqueur doit être reflété dans un en-tête.
        from tscan_core.scan.detections.header_injection import (
            _marker_in_non_standard_header,
        )

        return _marker_in_non_standard_header(page)

    marker = probe_info.get("signal_value")
    if signal_type == "body_marker":
        return page.body and str(marker).lower() in page.body.lower()
    if signal_type == "body_contains":
        return page.body and str(marker) in page.body
    if signal_type == "body_regex":
        try:
            return page.body and bool(re.search(str(marker), page.body))
        except re.error:
            return False
    return True  # type inconnu : ne pas conclure à un faux positif


def _base_score_explanation(rule: RuleDefinition) -> str:
    """Explication de score d'un constat encore non re-vérifié."""
    return json.dumps(
        [
            "Constat produit par le moteur de scan actif de Tscan.",
            (
                f"Score de base de la règle {rule.id} ({rule.name}) : "
                f"{rule.confidence_base:.2f}."
            ),
            "Statut Probable : seule une revue de l'analyste peut confirmer (RF-12).",
        ],
        ensure_ascii=False,
    )


def _load_explanation(finding: Finding) -> list[str]:
    """Reconstruit la liste d'explications de score d'un constat."""
    if not finding.score_explanation:
        return []
    try:
        value = json.loads(finding.score_explanation)
        return value if isinstance(value, list) else [str(value)]
    except json.JSONDecodeError:
        return [finding.score_explanation]


def _reward(session: Session, finding: Finding) -> None:
    """Renforce la confiance d'un constat reproduit, sans changer le statut."""
    old = finding.confidence_score or 0.5
    new = min(REVERIFY_CAP, old + REVERIFY_BOOST)
    finding.confidence_score = round(new, 2)

    explanation = _load_explanation(finding)
    explanation.append(
        "Re-vérification active non destructive positive (RF-23) : le fait décisif "
        f"a été reproduit sur {finding.matched_at or finding.scan.target}. Score "
        f"porté de {old:.2f} à {finding.confidence_score:.2f} (plafonné à "
        f"{REVERIFY_CAP:.2f} — le statut « Confirmée » reste une décision "
        "d'analyste, RF-12)."
    )
    finding.score_explanation = json.dumps(explanation, ensure_ascii=False)
    session.add(
        Evidence(
            finding_id=finding.id,
            evidence_type=EvidenceType.NOTE,
            content_text=(
                "Re-vérification active non destructive : le fait décisif a été "
                "reproduit par une nouvelle requête (RF-23). Statut laissé "
                "Probable — la confirmation finale relève de l'analyste (RF-12)."
            ),
        )
    )


def _flag_potential_false_positive(
    session: Session,
    finding: Finding,
    detail: str | None = None,
) -> None:
    """Constat non re-vérifié avec succès : potentiel faux positif.

    Une sonde peut fournir un détail spécifique (par exemple une erreur réseau),
    conservé dans l'explication et la preuve pour la revue de l'analyste.
    """
    old = finding.confidence_score or 0.5
    new = max(PFP_FLOOR, old - REVERIFY_PENALTY)
    finding.confidence_score = round(new, 2)

    explanation = _load_explanation(finding)
    explanation.append(
        (
            detail
            or "Le fait décisif n'a pas été reproduit sur "
            f"{finding.matched_at or finding.scan.target}."
        )
        + (
            f" Score réduit de {old:.2f} à {finding.confidence_score:.2f} — constat "
            "placé en potentiel faux positif pour revue analytique."
        )
    )
    finding.score_explanation = json.dumps(explanation, ensure_ascii=False)
    session.add(
        Evidence(
            finding_id=finding.id,
            evidence_type=EvidenceType.NOTE,
            content_text=(
                "Re-vérification active non destructive non concluante : le fait "
                "décisif n'a pas été re-vérifié avec succès. "
                f"{detail + ' ' if detail else ''}"
                "Constat placé en potentiel faux positif pour revue analytique."
            ),
        )
    )
    change_status(
        session,
        finding,
        FindingStatus.POTENTIAL_FALSE_POSITIVE,
        changed_by=AUTOMATIC_ACTOR,
        reason=NOT_REVERIFIED_REASON,
    )


# --- Familles en code : re-vérification par ré-observation directe ---


def _ensure_matched_page_cached(
    finding: Finding, config: ScanConfig, client, cache: dict
) -> None:
    """Met en cache la sous-page `finding.matched_at` pour re-vérifier les constats passifs."""
    url = (finding.matched_at or "").strip()
    if not url.startswith(("http://", "https://")):
        return
    if _match_key(url) == _match_key(config.target):
        return
    pages = cache.setdefault("pages", {})
    if url in pages:
        return
    try:
        pages[url] = fetch_url(client, url, **_REVERIFY_KWARGS)
    except ReconError:
        pass


def _run_xss(
    config: ScanConfig, client, observations: dict, cache: dict, on_event=None
) -> set[str]:
    root = _fresh_root(config, client, cache, on_event)
    return {
        _match_key(r.matched_at)
        for r in xss.run(config, client, root, observations, on_event=on_event)
    }


def _run_csrf(
    config: ScanConfig, client, observations: dict, cache: dict, on_event=None
) -> set[str]:
    root = _fresh_root(config, client, cache, on_event)
    return {
        _match_key(r.matched_at)
        for r in csrf.run(config, client, root, observations, on_event=on_event)
    }


def _run_sqli(
    config: ScanConfig, client, observations: dict, cache: dict, on_event=None
) -> set[str]:
    root = _fresh_root(config, client, cache, on_event)
    return {
        _match_key(r.matched_at)
        for r in sqli.run(config, client, root, observations, on_event=on_event)
    }


def _run_sensitive(
    config: ScanConfig, client, observations: dict, cache: dict, on_event=None
) -> set[str]:
    root = _fresh_root(config, client, cache, on_event)
    return {
        _match_key(r.matched_at)
        for r in sensitive_files.run(config, client, root, observations, on_event=on_event)
    }


def _run_listing(
    config: ScanConfig, client, observations: dict, cache: dict, on_event=None
) -> set[str]:
    root = _fresh_root(config, client, cache, on_event)
    return {
        _match_key(r.matched_at)
        for r in directory_listing.run(
            config, client, root, observations, pages={}, on_event=on_event
        )
    }


def _run_cors(
    config: ScanConfig, client, observations: dict, cache: dict, on_event=None
) -> set[str]:
    root = _fresh_root(config, client, cache, on_event)
    return {
        _match_key(r.matched_at)
        for r in cors.run(config, client, root, observations, on_event=on_event)
    }


def _run_path_traversal(
    config: ScanConfig, client, observations: dict, cache: dict, on_event=None
) -> set[str]:
    root = _fresh_root(config, client, cache, on_event)
    return {
        _match_key(r.matched_at)
        for r in path_traversal.run(
            config, client, root, observations, pages={}, on_event=on_event
        )
    }


def _run_open_redirect(
    config: ScanConfig, client, observations: dict, cache: dict, on_event=None
) -> set[str]:
    root = _fresh_root(config, client, cache, on_event)
    return {
        _match_key(r.matched_at)
        for r in open_redirect.run(
            config, client, root, observations, pages={}, on_event=on_event
        )
    }


def _run_cmd_injection(
    config: ScanConfig, client, observations: dict, cache: dict, on_event=None
) -> set[str]:
    root = _fresh_root(config, client, cache, on_event)
    return {
        _match_key(r.matched_at)
        for r in cmd_injection.run(
            config, client, root, observations, pages={}, on_event=on_event
        )
    }


def _run_ssti(
    config: ScanConfig, client, observations: dict, cache: dict, on_event=None
) -> set[str]:
    root = _fresh_root(config, client, cache, on_event)
    return {
        _match_key(r.matched_at)
        for r in ssti.run(
            config, client, root, observations, pages={}, on_event=on_event
        )
    }


def _run_ssrf(
    config: ScanConfig, client, observations: dict, cache: dict, on_event=None
) -> set[str]:
    root = _fresh_root(config, client, cache, on_event)
    return {
        _match_key(r.matched_at)
        for r in ssrf.run(
            config, client, root, observations, pages={}, on_event=on_event
        )
    }


def _run_header_injection(
    config: ScanConfig, client, observations: dict, cache: dict, on_event=None
) -> set[str]:
    root = _fresh_root(config, client, cache, on_event)
    return {
        _match_key(r.matched_at)
        for r in header_injection.run(
            config, client, root, observations, pages={}, on_event=on_event
        )
    }


def _run_weak_hash(
    config: ScanConfig, client, observations: dict, cache: dict, on_event=None
) -> set[str]:
    root = _fresh_root(config, client, cache, on_event)
    return {
        _match_key(r.matched_at)
        for r in weak_hash.run(
            config, client, root, observations, pages={}, on_event=on_event
        )
    }


def _run_permissions_policy(
    config: ScanConfig, client, observations: dict, cache: dict, on_event=None
) -> set[str]:
    root = _fresh_root(config, client, cache, on_event)
    return {
        _match_key(r.matched_at)
        for r in permissions_policy.run(
            config, client, root, observations, pages={}, on_event=on_event
        )
    }


def _run_modern_web_app(
    config: ScanConfig, client, observations: dict, cache: dict, on_event=None
) -> set[str]:
    root = _fresh_root(config, client, cache, on_event)
    return {
        _match_key(r.matched_at)
        for r in modern_web_app.run(
            config, client, root, observations, pages={}, on_event=on_event
        )
    }


def _run_header_notset(
    config: ScanConfig, client, observations: dict, cache: dict, on_event=None
) -> set[str]:
    root = _fresh_root(config, client, cache, on_event)
    return {
        _match_key(r.matched_at)
        for r in header_notset.run(
            config, client, root, observations, pages={}, on_event=on_event
        )
    }


def _run_tls(config: ScanConfig, client, observations: dict, cache: dict) -> set[str]:
    del client, observations, cache
    try:
        info = probe_tls(config.hostname, config.port)
    except TlsProbeError:
        return set()
    return {_match_key(r.matched_at) for r in tls_weak.run(config, {"tls": info.to_dict()})}


def _make_pages_runner(module):
    """Fabrique de re-vérification pour les familles passives prenant `pages`."""

    def _runner(
        config: ScanConfig, client, observations: dict, cache: dict, on_event=None
    ) -> set[str]:
        root = _fresh_root(config, client, cache, on_event)
        pages = cache.get("pages") or {}
        return {
            _match_key(r.matched_at)
            for r in module.run(
                config, client, root, observations, pages=pages, on_event=on_event
            )
        }

    return _runner


_run_csrf = _make_pages_runner(csrf)
_run_listing = _make_pages_runner(directory_listing)
_run_weak_hash = _make_pages_runner(weak_hash)
_run_permissions_policy = _make_pages_runner(permissions_policy)
_run_modern_web_app = _make_pages_runner(modern_web_app)
_run_header_notset = _make_pages_runner(header_notset)
_run_waf = _make_pages_runner(waf)
_run_csp = _make_pages_runner(csp)
_run_security_headers = _make_pages_runner(security_headers)
_run_zap_passive = _make_pages_runner(zap_passive)
_run_cookies = _make_pages_runner(cookies)
_run_sri = _make_pages_runner(sri)
_run_xdomain_js = _make_pages_runner(xdomain_js)
_run_timestamp = _make_pages_runner(timestamp)
_run_big_redirect = _make_pages_runner(big_redirect)


_CODE_RUNNERS = {
    "RULE-XSS-001": _run_xss,
    "RULE-CSRF-001": _run_csrf,
    "RULE-SQLI-001": _run_sqli,
    "RULE-SENSITIVE-FILES-001": _run_sensitive,
    "RULE-LISTING-001": _run_listing,
    "RULE-CORS-001": _run_cors,
    "RULE-TLS-WEAK-001": _run_tls,
    "RULE-PATH-TRAVERSAL-001": _run_path_traversal,
    "RULE-OPEN-REDIRECT-001": _run_open_redirect,
    "RULE-CMD-INJECTION-001": _run_cmd_injection,
    "RULE-SSTI-001": _run_ssti,
    "RULE-SSRF-001": _run_ssrf,
    "RULE-HDR-INJECTION-001": _run_header_injection,
    "RULE-WEAK-HASH-001": _run_weak_hash,
    "RULE-PERMISSIONS-NOTSET-001": _run_permissions_policy,
    "RULE-MODERN-APP-001": _run_modern_web_app,
    "RULE-HSTS-NOTSET-001": _run_header_notset,
    "RULE-XCTO-NOTSET-001": _run_header_notset,
    "RULE-XFO-NOTSET-001": _run_header_notset,
    "RULE-WAF-001": _run_waf,
    "RULE-CSP-NOTSET-001": _run_csp,
    "RULE-CSP-WILDCARD-001": _run_csp,
    "RULE-CSP-UNSAFE-INLINE-SCRIPT-001": _run_csp,
    "RULE-CSP-UNSAFE-INLINE-STYLE-001": _run_csp,
    "RULE-CSP-NO-FALLBACK-001": _run_csp,
    "RULE-XPOWEREDBY-001": _run_security_headers,
    "RULE-COOKIE-001": _run_cookies,
    "RULE-SRI-001": _run_sri,
    "RULE-XDOMAIN-JS-001": _run_xdomain_js,
    "RULE-TIMESTAMP-001": _run_timestamp,
    "RULE-BIG-REDIRECT-001": _run_big_redirect,
    "RULE-CT-MISSING-001": _run_zap_passive,
    "RULE-SUSPICOMM-001": _run_zap_passive,
    "RULE-CACHE-CONTROL-001": _run_zap_passive,
    "RULE-RETRIEVED-CACHE-001": _run_zap_passive,
    "RULE-SERVER-HEADER-001": _run_zap_passive,
    "RULE-XASPNET-001": _run_zap_passive,
    "RULE-XCHROME-001": _run_zap_passive,
    "RULE-XDEBUG-001": _run_zap_passive,
    "RULE-TABNABBING-001": _run_zap_passive,
    "RULE-WEAK-AUTH-001": _run_zap_passive,
    "RULE-HASH-001": _run_zap_passive,
    "RULE-BASE64-001": _run_zap_passive,
    "RULE-SOURCE-001": _run_zap_passive,
    "RULE-AUTH-REQ-001": _run_zap_passive,
    "RULE-SESSION-MGMT-001": _run_zap_passive,
    "RULE-SENSITIVE-URL-001": _run_zap_passive,
    "RULE-CROSS-DOMAIN-001": _run_zap_passive,
    "RULE-CHARSET-001": _run_zap_passive,
}


# --- Composants vulnérables : ré-expression + correspondance CVE locale ---


def _component_reproduced(
    session: Session,
    finding: Finding,
    config: ScanConfig,
    client,
    cache: dict,
) -> bool:
    """Vrai si la même CVE du titre est toujours rattachable à la même version
    détectée sur une nouvelle réponse de la cible (cache CVE local uniquement,
    aucun appel réseau hors cible, ES-09)."""
    match = re.search(r"\bCVE-\d{4}-\d{4,7}\b", finding.title or "")
    if match is None:
        return False

    root = _fresh_root(config, client, cache)
    matches = fingerprint.fingerprint_response(
        root.headers, root.body, load_technologies()
    )
    for technology in matches:
        if technology.version is None or technology.cpe_alias is None:
            continue
        for entry in lookup_component(
            session,
            f"{technology.cpe_alias} {technology.version}",
            allow_network=False,
        ):
            if entry.cve_id == match.group(0):
                return True
    return False


# --- Utilitaires ---


def _fresh_root(config: ScanConfig, client, cache: dict, on_event=None) -> RootResponse:
    """Requête fraîche vers la racine de la cible (même sonde qu'à la
    reconnaissance), partagée entre familles pendant la re-vérification."""
    if "root" not in cache:
        cache["root"] = fetch_url(client, config.target, **_REVERIFY_KWARGS)
        notify(
            on_event, "confirm", f"GET {config.target} -> {cache['root'].status_code}", None
        )
    return cache["root"]


def _page_path(config: ScanConfig, client, cache: dict, path: str, on_event=None) -> RootResponse:
    """Re-sonde la même route fermée qu'à la détection ; le résultat est mis
    en cache pour les éventuels autres constats du même chemin."""
    key = f"page:{path}"
    if key not in cache:
        url = f"{config.target.rstrip('/')}{path}"
        cache[key] = fetch_url(client, url, **_REVERIFY_KWARGS)
        notify(on_event, "confirm", f"GET {url} -> {cache[key].status_code}", None)
    return cache[key]


def _calibration_path(
    config: ScanConfig, client, cache: dict, on_event=None
) -> tuple[RootResponse | None, str | None]:
    """Sentinelle anti soft-404 de la re-vérification (une seule par scan).

    Même contrôle négatif qu'à la détection (orchestrator.py) : un chemin
    inexistant aléatoire sert de référence du comportement générique du
    serveur. Un échec réseau n'est pas fatal : la calibration vaut None et
    l'évaluation retombe sur le statut seul.
    """
    if "calibration" not in cache:
        from tscan_core.scan.checks import new_calibration_token

        token = new_calibration_token()
        url = f"{config.target.rstrip('/')}/tscan-calib-{token}"
        try:
            cache["calibration"] = fetch_url(client, url, **_REVERIFY_KWARGS)
            cache["calibration_token"] = token
            notify(on_event, "confirm", f"GET {url} -> {cache['calibration'].status_code} (sentinelle)", None)
        except ReconError:
            cache["calibration"] = None
            cache["calibration_token"] = None
    return cache["calibration"], cache["calibration_token"]


def _match_key(url: str | None) -> str:
    """Clé d'identité d'un constat : schéma + hôte + chemin normalisés.

    La querystring est volontairement écartée ; une sonde de re-vérification
    génère une nouvelle valeur aléatoire (nonce XSS, variation de charge SQLi).
    """
    if not url:
        return ""
    parsed = urlparse(url)
    path = parsed.path.rstrip("/") or "/"
    return f"{parsed.scheme.lower()}://{parsed.netloc.lower()}{path}"


def _check_by_id(rule: RuleDefinition, check_id: str | None) -> dict:
    """Cherche le check d'une règle par son identifiant ; sinon premier check."""
    if check_id is not None:
        for raw in rule.checks:
            if raw.get("id") == check_id:
                return raw
    return rule.checks[0] if rule.checks else {}
