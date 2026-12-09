"""Orchestrateur du scan actif de Tscan (chapitre 10, RF-15 à RF-20).

Ordonne les étapes d'un scan actif et garantit le respect du cadre de
sécurité défini par `ScanConfig` :

1. vérification de l'autorisation explicite (ES-01) -- aucun scan actif ne
   peut être enregistré sans elle ;
2. validation des règles déclaratives avant tout enregistrement (un check
   mal formé refuse le scan avec une erreur explicite, il ne peut pas
   échouer en silence) ;
3. journalisation du scan en base dès le départ (cible, horodatages,
   périmètre appliqué, mode sécurisé) -- ES-05 : chaque scan actif est
   tracé, y compris en cas d'échec réseau ;
4. reconnaissance : requête racine, puis sonde TLS pour une cible https ;
5. fingerprinting passif des technologies (RF-16) ;
6. détections de la semaine 7b : en-têtes de sécurité manquants (RF-17),
   clickjacking (RF-17), accès non autorisé basique par sondes GET bénignes
   (RF-20), composants vulnérables connus via le cache CVE local (RF-18) ;
7. clôture du scan (horodatage de fin, durée).

Les détections produisent des `Finding` liés au scan, au statut `Probable`
(constat passif, non confirmé activement : la confirmation active est le
bloc de la semaine 8).
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import UTC, datetime

import httpx
from sqlalchemy.orm import Session

from tscan_core.knowledge_base.finding_whitelist import apply_whitelist
from tscan_core.knowledge_base.update_manager import lookup_component
from tscan_core.models import (
    Evidence,
    EvidenceType,
    Finding,
    FindingStatus,
    Scan,
    ScanType,
    TechnologyDetection,
)
from tscan_core.recon import fingerprint
from tscan_core.recon.client import (
    ReconError,
    RootResponse,
    create_http_client,
    fetch_root,
    fetch_url,
)
from tscan_core.recon.crawler import crawl
from tscan_core.recon.fingerprint import TechnologyMatch
from tscan_core.recon.tls import TlsInfo, TlsProbeError, probe_tls
from tscan_core.rule_engine.loader import load_rules
from tscan_core.rule_engine.schema import RuleDefinition
from tscan_core.scan.checks import (
    CheckResult,
    evaluate_rule_checks,
    new_calibration_token,
    superseded_headers,
    validate_rule_checks,
)
from tscan_core.scan.config import ScanConfig, ScanConfigError
from tscan_core.scan.confirmation import reverify_active_findings
from tscan_core.scan.detections import (
    FindingInfo,
    check_deadline,
    persist_abstained_probes,
    run_active_detections,
)
from tscan_core.scan.interrupt import ScanCancelledError, ScanInterrupt
from tscan_core.scan.progress import notify
from tscan_core.scan.request_log import RequestHistory

ENGINE_SOURCE = "tscan_engine"

# Chaque détection 7b est liée à la règle de sa famille (celle-ci doit exister
# dans rules/ : son identifiant est chargé dynamiquement, cette constante ne
# sert que de filet de sécurité si le fichier venait à disparaître).
FALLBACK_COMPONENT_RULE_ID = "RULE-VULNCOMP-001"

_CHECK_FAMILIES = {"headers", "clickjacking", "bac"}

# Familles de détection actives de la semaine 8 : implémentées en code dans
# `tscan_core.scan.detections`, exécutées quand leur nom figure dans le
# périmètre autorisé par l'utilisateur (ES-02).
_ACTIVE_DETECTION_TESTS = {
    "xss",
    "csrf",
    "sqli",
    "sensitive-files",
    "directory-listing",
    "cors",
    "tls",
    "path-traversal",
    "open-redirect",
    "cmd-injection",
    "ssti",
    "ssrf",
    "header-injection",
    "weak-hash",
    "security-headers",
    "big-redirect",
    "permissions-policy",
    "modern-web-app",
    "header-notset",
    "zap-passives",
}


@dataclass(frozen=True)
class ScanOutcome:
    """Résultat d'un scan actif retourné aux interfaces (CLI, GUI)."""

    scan_id: int
    target: str
    duration_seconds: float
    technologies: list[TechnologyMatch]
    recon_observations: dict
    findings: list[FindingInfo] = field(default_factory=list)
    # Re-vérification RF-23 et contrôles anti-faux-positifs : nombre de
    # constats placés en potentiel faux positif. Les compteurs « visibles »
    # tiennent compte de la whitelist d'affichage, sans supprimer les données.
    reproduced: int = 0
    potential_false_positives: int = 0
    visible_potential_false_positives: int = 0
    filtered_potential_false_positives: int = 0
    interrupted: bool = False
    # Journal structuré des requêtes HTTP du scan (format « History » ZAP),
    # à destination des interfaces : ID, horodatages WAT, méthode, URL, code,
    # raison. Vide si aucun écouteur de requête n'a été fourni.
    request_log: RequestHistory = field(default_factory=RequestHistory)


def run_recon_scan(
    session: Session,
    config: ScanConfig,
    http_client: httpx.Client | None = None,
    on_event=None,
    on_request=None,
    request_delay: float | None = None,
    interrupt: ScanInterrupt | None = None,
    resume_scan_id: int | None = None,
) -> ScanOutcome:
    """Exécute le scan actif autorisé (reconnaissance + détections passives).

    Le scan est journalisé en base avant toute sonde (ES-05) : même un scan
    dont la cible ne répond pas laisse une trace exploitable. Les erreurs
    réseau sont enregistrées dans `recon_json` puis remontées à l'appelant
    (`ReconError`) pour affichage.

    `http_client` permet d'injecter un client simulé dans les tests ; le
    client réel est créé ici sinon (le seul autre composant à créer un client
    réseau pour une cible, avec `probe_tls`).

    `on_event` est un écouteur optionnel appelé à chaque étape observable du
    scan (`ScanProgressEvent` de `tscan_core.scan.progress`, semaine 11) :
    sondes GET, TLS, crawl, détections et re-vérifications, pour afficher la
    progression en temps réel depuis les interfaces.

    `interrupt` (parité OWASP ZAP) : un `ScanInterrupt` par lequel l'interface
    peut demander l'arrêt du scan à tout moment. S'il n'est pas fourni, un
    drapeau interne est créé ; il est attaché à la configuration et le scan
    se clôture proprement (constats déjà enregistrés conservés) quand il est
    levé.
    """
    if not config.authorized and config.engagement_id is None:  # ES-01
        raise ScanConfigError(
            "Scan refusé : aucune autorisation explicite ni engagement actif pour la cible "
            f"{config.target!r} (ES-01). Utilisez --engagement <id> (ou --authorized)."
        )

    from tscan_core.scan.scope import ScopePolicy

    scope_policy = None
    engagement_target_id = config.target_id
    engagement_max_rps: float | None = None
    if config.engagement_id is not None:
        from tscan_core.models import Engagement
        from tscan_core.scan.scope import validate_engagement_active

        engagement = session.get(Engagement, config.engagement_id)
        if engagement is None:
            raise ScanConfigError(f"Engagement #{config.engagement_id} introuvable (ES-01).")
        validate_engagement_active(engagement)
        scope_policy = ScopePolicy.from_engagement(engagement)
        ok_target, reason_target = scope_policy.check_url(config.target)
        if not ok_target:
            raise ScanConfigError(
                f"Cible {config.target!r} hors périmètre de l'engagement #{engagement.id} : "
                f"{reason_target}"
            )
        if engagement_target_id is None:
            engagement_target_id = engagement.target_id
        engagement_max_rps = engagement.max_rps

    auth_manager = None
    auth_ref = config.auth_profile_id if config.auth_profile_id is not None else config.auth_profile
    if auth_ref is not None:
        from tscan_core.scan.auth import AuthError, AuthSessionManager, get_auth_profile

        profile = get_auth_profile(session, auth_ref)
        if profile is None:
            raise ScanConfigError(f"Profil d'authentification {auth_ref!r} introuvable.")
        auth_manager = AuthSessionManager(profile)
        if http_client is None:
            if request_delay is None:
                from tscan_core.recon.client import DEFAULT_REQUEST_DELAY

                request_delay = DEFAULT_REQUEST_DELAY
            if engagement_max_rps and engagement_max_rps > 0:
                request_delay = max(request_delay, 1.0 / engagement_max_rps)
            http_client = create_http_client(
                verify_tls=config.verify_tls, request_delay=request_delay
            )
        try:
            auth_manager.authenticate(http_client)
        except AuthError as exc:
            raise ScanConfigError(str(exc)) from exc

    # La sentinelle anti soft-404 des détections actives (P2) est calibrée
    # une fois par scan : le cache mémoire est réinitialisé ici pour qu'aucune
    # calibration d'un scan précédent ne fuite dans celui-ci.
    from tscan_core.scan.detections.sentinel import reset_calibration

    reset_calibration()

    if interrupt is None:
        interrupt = ScanInterrupt()
    # Le drapeau est attaché à la config (frozen) pour que `check_deadline`,
    # appelée partout, le lise sans changer sa signature.
    object.__setattr__(config, "_interrupt", interrupt)

    rules = _load_rules_for(config)

    from tscan_core.scan.checkpoint import load_checkpoint, save_checkpoint

    started_at = datetime.now(UTC)
    observations: dict = {}
    ckpt = load_checkpoint(observations)
    if resume_scan_id is not None:
        scan = session.get(Scan, resume_scan_id)
        if scan is None:
            raise ScanConfigError(f"Scan #{resume_scan_id} introuvable pour reprise.")
        if scan.target != config.target:
            raise ScanConfigError(
                f"Cible incohérente pour reprise du scan #{resume_scan_id} : "
                f"{scan.target!r} != {config.target!r}."
            )
        if scan.recon_json:
            try:
                loaded = json.loads(scan.recon_json)
                if isinstance(loaded, dict):
                    observations = loaded
            except json.JSONDecodeError:
                observations = {}
        ckpt = load_checkpoint(observations)
        scan.finished_at = None
        session.commit()
        notify(on_event, "start", f"Reprise du scan #{scan.id} sur {config.target}", 0)
    else:
        notify(on_event, "start", f"Scan actif démarré sur {config.target}", 0)
        scan = Scan(
            scan_type=ScanType.ACTIVE_SCAN,
            source=ENGINE_SOURCE,
            target=config.target,
            target_id=engagement_target_id,
            engagement_id=config.engagement_id,
            auth_profile_id=auth_manager.profile.id if auth_manager is not None else None,
            authorized=True,
            safe_mode=config.safe_mode,
            config_json=config.to_json(),
        )
        session.add(scan)
        session.commit()  # le scan est tracé dès le départ, même si le réseau échoue

    technologies: list[TechnologyMatch] = []
    findings: list[FindingInfo] = []
    if http_client is None:
        if request_delay is None:
            # Valeur par défaut depuis le rayon : rythme prudent entre requêtes.
            from tscan_core.recon.client import DEFAULT_REQUEST_DELAY

            request_delay = DEFAULT_REQUEST_DELAY
        if engagement_max_rps and engagement_max_rps > 0:
            request_delay = max(request_delay, 1.0 / engagement_max_rps)
        http_client = create_http_client(
            verify_tls=config.verify_tls, request_delay=request_delay
        )
    client = http_client
    if scope_policy is None and not config.safe_mode:
        scope_policy = ScopePolicy(
            allow_rules=[("host", config.hostname, config.port)]
        )
    if not config.safe_mode:
        observations["unsafe_mode"] = {
            "enabled": True,
            "confirmed": config.unsafe_confirmed,
            "scope_enforced": scope_policy is not None,
        }
        notify(
            on_event,
            "start",
            "⚠ Mode potentiellement destructif activé (safe_mode=False) : requêtes POST/PUT/DELETE autorisées dans le périmètre.",
            0,
        )

    if scope_policy is not None:
        client._tscan_scope_policy = scope_policy  # type: ignore[attr-defined]

    # Journal structuré des requêtes (format « History » ZAP) : quand un
    # écouteur `on_request` est fourni (interface graphique), on branche un
    # `RequestHistory` sur le client pour que chaque requête GET soit
    # remontée en temps réel (ID, horodatages WAT, méthode, URL, code, raison).
    request_log: RequestHistory = RequestHistory(on_record=on_request)
    if on_request is not None:
        client._tscan_request_log = request_log  # type: ignore[attr-defined]

    try:
        notify(on_event, "recon", f"GET {config.target} (racine)…", 5)
        root = fetch_root(client, config.target)
        observations.update(
            {
                "status_code": root.status_code,
                "final_url": root.final_url,
                "body_truncated": root.body_truncated,
                "server_header": root.headers.get("server"),
            }
        )
        if auth_manager is not None:
            renewed = auth_manager.ensure_authenticated(client, root)
            observations["auth"] = {
                "profile": auth_manager.profile.name,
                "auth_type": auth_manager.profile.auth_type,
                "reauth_count": auth_manager.reauth_count,
            }
            if renewed:
                notify(on_event, "auth", f"Session renouvelée ({auth_manager.profile.name})", None)
        notify(on_event, "recon", f"GET {root.final_url} -> {root.status_code}", 10)
        check_deadline(config, started_at)

        if "recon" not in ckpt.completed_stages:
            if config.scheme == "https":
                notify(on_event, "tls", f"Sonde TLS {config.hostname}:{config.port}…", 15)
                observations["tls"] = _probe_tls_observation(config)
                notify(on_event, "tls", "Sonde TLS terminée", 15)

            check_deadline(config, started_at)

            if "fingerprint" in config.allowed_tests:
                technologies = fingerprint.fingerprint_response(
                    root.headers, root.body, fingerprint.load_technologies()
                )
                for match in technologies:
                    session.add(
                        TechnologyDetection(
                            scan_id=scan.id,
                            technology_name=match.name,
                            label=match.label,
                            version=match.version,
                            cpe_alias=match.cpe_alias,
                            source=match.source,
                        )
                    )
                if technologies:
                    labels = ", ".join(
                        f"{m.label} {m.version or ''}".strip() for m in technologies[:6]
                    )
                    notify(
                        on_event,
                        "fingerprint",
                        f"Fingerprint : {len(technologies)} technologie(s) ({labels})",
                        20,
                    )
                else:
                    notify(on_event, "fingerprint", "Aucune technologie reconnue", 20)

            if "components" in config.allowed_tests:
                findings += _detect_vulnerable_components(session, scan, technologies, rules)
                # Constats de composants visibles en direct depuis les autres
                # connexions (interface), comme le reste du scan au fil de l'eau.
                session.commit()
            save_checkpoint(session, scan, observations, "recon")
    except (ReconError, ScanConfigError) as exc:
        # ES-05 : un scan interrompu (réseau injoignable, durée maximale
# atteinte) reste tracé, clôturé et daté, avant remontée de l'erreur.
        observations["error"] = str(exc)
        if scope_policy is not None and scope_policy.audit_log:
            observations["scope_audit"] = list(scope_policy.audit_log)
        scan.recon_json = json.dumps(observations, ensure_ascii=False)
        scan.finished_at = datetime.now(UTC)
        session.commit()
        notify(on_event, "error", f"Scan interrompu : {exc}", None)
        raise
    except ScanCancelledError:
        # Arrêt manuel (bouton « Arrêter » / Ctrl+C) pendant reconnaissance :
        # le scan est clôturé proprement et retourne `interrupted=True`, sans
        # propager l'exception (parité OWASP ZAP : arrêt propre, constats
        # déjà trouvés conservés).
        observations["error"] = "Scan interrompu par l'utilisateur."
        observations["crawl_stats"] = observations.get("crawl_stats", {})
        observations["crawl_stats"]["stopped_by_interrupt"] = True
        scan.recon_json = json.dumps(observations, ensure_ascii=False)
        scan.finished_at = datetime.now(UTC)
        session.commit()
        notify(on_event, "error", "Scan interrompu par l'utilisateur.", None)
        duration = (datetime.now(UTC) - started_at).total_seconds()
        return ScanOutcome(
            scan_id=scan.id,
            target=config.target,
            duration_seconds=duration,
            technologies=technologies,
            recon_observations=observations,
            findings=findings,
            reproduced=0,
            potential_false_positives=0,
            interrupted=True,
            request_log=request_log,
        )

    # ── Crawl des pages du site (RF-24) ───────────────────────────────
    # Le crawlur découvre toutes les pages accessibles en suivant les liens
    # internes, ce qui permet aux modules de détection de tester un périmètre
    # beaucoup plus large que les seuls chemins prédéfinis.
    pages: dict[str, RootResponse] = {}
    if ("headers" in config.allowed_tests or "clickjacking" in config.allowed_tests
            or "bac" in config.allowed_tests or _ACTIVE_DETECTION_TESTS & config.allowed_tests):
        if "crawl" in ckpt.completed_stages:
            notify(
                on_event,
                "crawl",
                f"Reprise : crawl restauré ({len(ckpt.crawled_urls)} URL(s))",
                35,
            )
            from tscan_core.recon.client import fetch_url

            for cached_url in ckpt.crawled_urls:
                if cached_url == root.final_url or cached_url == config.target:
                    pages[cached_url] = root
                else:
                    try:
                        pages[cached_url] = fetch_url(client, cached_url)
                    except ReconError:
                        continue
        else:
            try:
                notify(
                    on_event,
                    "crawl",
                    f"Crawl de {config.target} (profondeur {config.crawl_max_depth})…",
                    20,
                )
                pages = crawl(
                    client,
                    config.target,
                    max_depth=config.crawl_max_depth,
                    max_pages=config.crawl_max_pages,
                    max_duration_seconds=config.crawl_max_duration,
                    started_at=started_at,
                    observations=observations,
                    on_event=on_event,
                    concurrency=6,
                    interrupt=interrupt,
                )
                observations["crawl_stats"] = observations.get("crawl_stats", {})
                observations["crawl_stats"]["pages_found"] = len(pages)
                if not interrupt.is_set():
                    save_checkpoint(
                        session, scan, observations, "crawl", crawled_urls=list(pages.keys())
                    )
                notify(on_event, "crawl", f"Crawl terminé : {len(pages)} page(s)", 35)
            except ReconError as exc:
                observations["crawl_error"] = str(exc)
                notify(on_event, "crawl", f"Crawl interrompu : {exc}", None)

    if config.ajax_spider and not interrupt.is_set() and "ajax_spider" not in ckpt.completed_stages:
        from tscan_core.scan.ajax_spider import run_ajax_spider

        ajax_depth = config.crawl_max_depth if config.crawl_max_depth is not None else config.max_depth
        ajax_outcome = run_ajax_spider(
            config.target,
            max_pages=config.ajax_max_pages,
            max_depth=ajax_depth,
            max_duration_seconds=config.crawl_max_duration,
            timeout_ms=config.ajax_timeout_ms,
            verify_tls=config.verify_tls,
            scope_policy=scope_policy,
            on_event=on_event,
            on_request=on_request,
            interrupt=interrupt,
            started_at=started_at,
        )
        added_ajax = 0
        for url, resp in ajax_outcome.pages.items():
            if url not in pages:
                pages[url] = resp
                added_ajax += 1
        observations["ajax_spider"] = {
            "available": ajax_outcome.available,
            "pages_found": len(ajax_outcome.pages),
            "added_pages": added_ajax,
            "xhr_urls": list(ajax_outcome.xhr_urls),
            "skipped_reason": ajax_outcome.skipped_reason,
        }
        observations.setdefault("crawl_stats", {})["pages_found"] = len(pages)
        if not interrupt.is_set():
            save_checkpoint(
                session, scan, observations, "ajax_spider", crawled_urls=list(pages.keys())
            )

    # Un crawl stoppé manuellement (ScanInterrupt) arrête proprement le scan
    # avant les détections : les pages déjà crawleurs restent analysées.
    interrupted = interrupt.is_set()
    if interrupted:
        observations["crawl_stats"]["stopped_by_interrupt"] = True

    if _CHECK_FAMILIES & config.allowed_tests and not interrupted and "checks" not in ckpt.completed_stages:
        try:
            check_findings, pages = _run_declarative_checks(
                session,
                scan,
                config,
                root,
                rules,
                client,
                observations,
                started_at,
                pages,
                on_event,
            )
            findings += check_findings
# Détections déclaratives (en-têtes, clickjacking, BAC) : commit
            # immédiat pour que l'interface les voie dès ce bloc terminé.
            session.commit()
            notify(
                on_event,
                "checks",
                f"{len(check_findings)} constat(s) déclaratif(s) (en-têtes, clickjacking, BAC)",
                45,
            )
            if not interrupt.is_set():
                save_checkpoint(session, scan, observations, "checks")
        except ReconError as exc:
            # Une sonde de détection qui échoue sur le réseau ne doit pas
            # faire échouer tout le scan : le constat est tracé, le reste des
            # observations reste valide. (La durée maximale, elle, interrompt.)
            observations["detections_error"] = str(exc)
        except ScanCancelledError:
            interrupted = True
            observations["detections_error"] = "Scan interrompu par l'utilisateur."
        except ScanConfigError as exc:
            # ES-05 : la durée maximale (check_deadline) est une interruption
            # à part entière pendant les détections : le scan se clôture
            # proprement et conserve les constats déjà accumulés, au lieu de
            # propager l'exception et de les perdre (parité OWASP ZAP).
            interrupted = True
            observations["detections_error"] = f"Scan interrompu : durée maximale atteinte ({exc})."

    if (
        _ACTIVE_DETECTION_TESTS & config.allowed_tests
        and not interrupted
        and "active_detections" not in ckpt.completed_stages
    ):
        if auth_manager is not None and auth_manager.ensure_authenticated(client):
            observations["auth"]["reauth_count"] = auth_manager.reauth_count
            notify(on_event, "auth", f"Session renouvelée ({auth_manager.profile.name})", None)
        try:
            findings += run_active_detections(
                session, scan, config, root, client, observations, started_at, pages, on_event
            )
            if not interrupt.is_set():
                save_checkpoint(session, scan, observations, "active_detections")
        except ReconError as exc:
            observations["detections_error"] = str(exc)
        except ScanCancelledError:
            interrupted = True
            observations["detections_error"] = "Scan interrompu par l'utilisateur."
        except ScanConfigError as exc:
            # ES-05 : même traitement que l'interruption manuelle — la durée
            # maximale atteinte pendant les détections actives conserve les
            # constats déjà enregistrés et clôture le scan proprement.
            interrupted = True
            observations["detections_error"] = f"Scan interrompu : durée maximale atteinte ({exc})."

    reverify_stats = {"reproduced": 0, "potential_false_positives": 0, "probe_errors": 0}
    has_scan_findings = bool(findings) or (
        resume_scan_id is not None
        and session.query(Finding).filter(Finding.scan_id == scan.id).count() > 0
    )
    if has_scan_findings and not interrupted and "confirm" not in ckpt.completed_stages:
        try:
            notify(
                on_event,
                "confirm",
                "Re-vérification active des constats (RF-23)…",
                85,
            )
            reverify_stats = reverify_active_findings(
                session, scan, config, client, observations, started_at, on_event
            )
            if not interrupt.is_set():
                save_checkpoint(session, scan, observations, "confirm")
        except ReconError as exc:
            # Sondes de re-vérification indisponibles (réseau) : les constats
            # concernés restent Probable ; le scan continue (ES-05).
            observations["confirmations_error"] = str(exc)
            notify(on_event, "confirm", f"Re-vérifications indisponibles : {exc}", None)
        except ScanCancelledError:
            interrupted = True
            observations["confirmations_error"] = "Scan interrompu par l'utilisateur."
        except ScanConfigError as exc:
            # ES-05 : durée maximale atteinte pendant la re-vérification : les
            # constats déjà trouvés sont conservés, le scan se clôture.
            interrupted = True
            observations["confirmations_error"] = f"Scan interrompu : durée maximale atteinte ({exc})."

    # Machine anti-faux-positifs (sémantique choisie) : les sondes écartées
    # par les contrôles (sentinelle anti soft-404 P2, verdict différentiel P1,
    # baseline XSS P1) ne restent pas de simples compteurs — elles deviennent
    # des constats visibles au statut « Potentiel faux positif » (RF-12 : la
    # revue analytique tranche). Appel unique, placé APRÈS la re-vérification
    # : les écarts des re-runs RF-23 sont ainsi regroupés avec ceux de la
    # détection (une même sonde écartée deux fois = un constat au lieu de deux).
    abstained = persist_abstained_probes(session, scan, observations, on_event)
    # Les sondes écartées deviennent elles aussi des Findings PFP : elles
    # doivent entrer dans le même bilan que les contradictions RF-23.
    findings.extend(abstained)

    if technologies:
        from tscan_core.scan.tech_gating import apply_technology_gating

        gated_count = apply_technology_gating(session, scan, technologies)
        if gated_count:
            observations.setdefault("anti_fp", {})["tech_gated"] = gated_count

    from tscan_core.correlation.fp_memory import apply_fp_memory

    fp_mem_count = apply_fp_memory(session, target=config.target, scan_id=scan.id)
    if fp_mem_count:
        observations.setdefault("anti_fp", {})["fp_memory_flagged"] = fp_mem_count

    pfp_findings = (
        session.query(Finding)
        .filter(Finding.scan_id == scan.id, Finding.status == FindingStatus.POTENTIAL_FALSE_POSITIVE)
        .all()
    )
    visible_pfp_findings = apply_whitelist(pfp_findings)
    pfps = len(pfp_findings)
    visible_pfps = len(visible_pfp_findings)
    filtered_pfps = pfps - visible_pfps

    if scope_policy is not None and scope_policy.audit_log:
        observations["scope_audit"] = list(scope_policy.audit_log)
    save_checkpoint(
        session,
        scan,
        observations,
        stage=None if interrupted else "done",
        interrupted=interrupted,
    )
    scan.finished_at = datetime.now(UTC)
    session.commit()

    # La durée est calculée avec des horodatages Python purs : relire
    # `scan.finished_at` depuis SQLite renverrait un datetime sans fuseau
    # (SQLite ne stocke pas le fuseau), non soustraisible au départ UTC.
    duration = (datetime.now(UTC) - started_at).total_seconds()
    reproduced = reverify_stats["reproduced"]
    pfp_visibility = (
        f" ({visible_pfps} affiché(s), {filtered_pfps} masqué(s) par la whitelist)"
        if filtered_pfps
        else ""
    )
    if interrupted:
        notify(
            on_event,
            "done",
            f"Scan interrompu par l'utilisateur après {duration:.1f}s — "
            f"{len(findings)} constat(s) enregistré(s) — {reproduced} re-vérifié(s), "
            f"{pfps} potentiel(s) faux positif(s){pfp_visibility}.",
            100,
        )
        return ScanOutcome(
            scan_id=scan.id,
            target=config.target,
            duration_seconds=duration,
            technologies=technologies,
            recon_observations=observations,
            findings=findings,
            reproduced=reproduced,
            potential_false_positives=pfps,
            visible_potential_false_positives=visible_pfps,
            filtered_potential_false_positives=filtered_pfps,
            interrupted=True,
            request_log=request_log,
        )
    notify(
        on_event,
        "done",
        f"Scan terminé en {duration:.1f}s — {len(findings)} constat(s), "
        f"{reproduced} re-vérifié(s) reproductible(s), {pfps} potentiel(s) "
        f"faux positif(s){pfp_visibility} — la confirmation finale relève de l'analyste.",
        100,
    )
    return ScanOutcome(
        scan_id=scan.id,
        target=config.target,
        duration_seconds=duration,
        technologies=technologies,
        recon_observations=observations,
        findings=findings,
        reproduced=reproduced,
        potential_false_positives=pfps,
        visible_potential_false_positives=visible_pfps,
        filtered_potential_false_positives=filtered_pfps,
        request_log=request_log,
    )


def _load_rules_for(config: ScanConfig) -> list[RuleDefinition]:
    """Charge les règles des familles concernées par le scan et les valide.

    Appelé avant l'enregistrement du scan : une règle mal formée refuse le
    scan avec une erreur explicite (même principe que `validate_target`).
    """
    active = {"headers", "clickjacking", "bac", "components"} & config.allowed_tests
    if not active:
        return []

    rules = load_rules()
    for rule in rules:
        if rule.checks:
            try:
                validate_rule_checks(rule)
            except Exception as exc:
                raise ScanConfigError(str(exc)) from exc
    return rules


def _run_declarative_checks(
    session: Session,
    scan: Scan,
    config: ScanConfig,
    root: RootResponse,
    rules: list[RuleDefinition],
    client: httpx.Client,
    observations: dict,
    started_at: datetime,
    crawled_pages: dict[str, RootResponse] | None = None,
    on_event=None,
) -> tuple[list[FindingInfo], dict[str, RootResponse]]:
    """Évalue les checks déclaratifs (headers, clickjacking, BAC).

    Les checks `path_status` exigent des sondes GET bénignes
    supplémentaires : elles sont préparées ici (une par chemin, toutes
    bornées par la durée maximale du scan), puis les règles sont évaluées
    sur la racine et sur ces sondes. Aucune sonde destructrice (ES-03) et
    aucun crawling (ES-02 : on ne sort pas de la cible ni de la liste
    fermée des chemins de la règle). Retourne les constats et la table des
    pages sondées (réutilisée par les détections actives de la semaine 8,
    pour ne pas re-sonder un chemin déjà connu).

    `crawled_pages` contient les pages découvertes par le crawlur, réutilisées
    pour ne pas refaire de requêtes redondantes.
    """
    pages: dict[str, RootResponse] = dict(crawled_pages) if crawled_pages else {}
    calibration: RootResponse | None = None
    calibration_token: str | None = None
    if "bac" in config.allowed_tests:
        base = config.target.rstrip("/")

        # Sentinelle anti soft-404 (contrôle négatif) : AVANT les sondes de
        # chemins, une requête GET vers un chemin inexistant aléatoire
        # (ex : /tscan-calib-k3v9x2m4qp1z) sert de référence du « bruit de
        # fond » du serveur. Une cible qui fabrique des soft-404 (200 générique
        # pour n'importe quel chemin) rendra ses 200 indiscernables du
        # contrôle : les constats d'exposition présumée ne seront pas produits
        # (un 200 ne prouve plus rien). Une seule requête pour tout le scan.
        calibration_token = new_calibration_token()
        calibration_url = f"{base}/tscan-calib-{calibration_token}"
        try:
            calibration = fetch_url(client, calibration_url)
            notify(
                on_event,
                "checks",
                f"GET {calibration_url} -> {calibration.status_code} (sentinelle)",
                None,
            )
        except ReconError as exc:
            # Sentinelle en échec réseau : la calibration est simplement
            # indisponible (les sondes de chemins restent évaluées sur leur
            # statut seul, comme avant). Tracé, jamais fatal.
            observations.setdefault("sondes", {})["sentinelle"] = str(exc)
            notify(on_event, "checks", f"GET {calibration_url} -> échec ({exc})", None)

        for rule in rules:
            for raw in rule.checks:
                if raw.get("type") != "path_status":
                    continue
                check_deadline(config, started_at)
                path = raw["path"]
                abs_url = f"{base}{path}"
                try:
                    pages[abs_url] = fetch_url(client, abs_url)
                    notify(
                        on_event,
                        "checks",
                        f"GET {abs_url} -> {pages[abs_url].status_code}",
                        None,
                    )
                except ReconError as exc:
                    observations.setdefault("sondes", {})[path] = str(exc)
                    notify(on_event, "checks", f"GET {abs_url} -> échec ({exc})", None)
        if calibration is not None:
            observations["sentinelle"] = {
                "url": calibration_url,
                "status_code": calibration.status_code,
                "token": calibration_token,
                "generic": calibration.status_code in (200, 204),
            }

    findings: list[FindingInfo] = []
    allowed = config.allowed_tests
    # Déduplication : les en-têtes couverts par une famille passive dédiée
    # active ne sont pas re-signalés par les checks déclaratifs (RULE-MISCONFIG-001).
    skip_headers = superseded_headers(allowed)
    for rule in rules:
        if not rule.checks:
            continue
        eligible = any(
            (raw.get("type") == "path_status" and "bac" in allowed)
            or (raw.get("type") == "header_absent" and "headers" in allowed)
            or (raw.get("type") == "clickjacking" and "clickjacking" in allowed)
            for raw in rule.checks
        )
        if not eligible:
            continue

        results = evaluate_rule_checks(
            rule, root, pages, calibration, calibration_token, skip_headers=skip_headers
        )
        for result in results:
            findings.append(
                _persist_finding(
                    session, scan, result, base_score=rule.confidence_base
                )
            )

    return findings, pages


def _persist_finding(
    session: Session, scan: Scan, result: CheckResult, base_score: float | None = None
) -> FindingInfo:
    """Crée le `Finding` et sa preuve pour un constat de check déclaratif.

    `base_score` : score de confiance de la règle YAML. Le constat démarre à
    cette valeur ; la re-vérification (RF-23) l'ajustera ensuite sans jamais
    confirmer — « Confirmée » est une décision d'analyste (RF-12).
    """
    finding = Finding(
        scan_id=scan.id,
        rule_id=result.rule_id,
        check_id=result.check_id,
        title=result.description[:255],
        description=result.description,
        category=result.category,
        severity=result.severity,
        matched_at=result.matched_url,
        status=FindingStatus.PROBABLE,
    )
    if base_score is not None:
        finding.confidence_score = base_score
        finding.score_explanation = json.dumps(
            [
                "Constat produit par le moteur de scan actif de Tscan.",
                f"Score de base de la règle {result.rule_id} : {base_score:.2f}.",
                (
                    "Statut Probable : la confirmation finale relève de la revue de "
                    "l'analyste (RF-12)."
                ),
            ],
            ensure_ascii=False,
        )
    session.add(finding)
    session.flush()  # identifiant requis par la preuve
    session.add(
        Evidence(
            finding_id=finding.id,
            evidence_type=EvidenceType.NOTE,
            content_text=result.evidence_text,
        )
    )
    return FindingInfo(
        title=finding.title,
        severity=finding.severity,
        category=finding.category,
        matched_at=finding.matched_at,
    )


def _detect_vulnerable_components(
    session: Session,
    scan: Scan,
    technologies: list[TechnologyMatch],
    rules: list[RuleDefinition],
) -> list[FindingInfo]:
    """RF-18 : correspondance version détectée -> CVE du cache local.

    Aucun appel réseau : `lookup_component(allow_network=False)` ne lit que
    le cache CVE local, préalablement rempli par la commande explicite
    `tscan lookup-cve` (ES-09). Un composant jamais interrogé ne produit
    aucun résultat -- l'absence de connaissance n'est pas une preuve.
    """
    vuln_rule = next((r for r in rules if r.category == "vulnerable_component"), None)
    findings: list[FindingInfo] = []

    for match in technologies:
        if match.version is None or match.cpe_alias is None:
            continue  # sans version, aucune correspondance CVE fiable (choix 7a)

        entries = lookup_component(
            session, f"{match.cpe_alias} {match.version}", allow_network=False
        )
        for entry in entries:
            if not entry.cve_id:
                continue  # entrée sentinelle : interrogé, aucune CVE connue

            severity = (entry.cvss_severity or "medium").lower()
            title = f"{match.label} {match.version} : {entry.cve_id}"
            description = entry.description or (
                f"Le composant {match.label} {match.version}, détecté sur la cible, "
                f"correspond à la vulnérabilité connue {entry.cve_id}."
            )
            evidence_text = (
                f"{match.label} {match.version} (preuve : {match.source}) -> {entry.cve_id}"
            )

            base_score = vuln_rule.confidence_base if vuln_rule else 0.5
            finding = Finding(
                scan_id=scan.id,
                rule_id=vuln_rule.id if vuln_rule else FALLBACK_COMPONENT_RULE_ID,
                title=title[:255],
                description=description,
                category="vulnerable_component",
                severity=severity,
                matched_at=scan.target,
                status=FindingStatus.PROBABLE,
                confidence_score=base_score,
            )
            finding.score_explanation = json.dumps(
                [
                    "Constat produit par le moteur de scan actif de Tscan.",
                    "Correspondance composant détecté -> CVE connue (cache local).",
                    f"Score de base de la règle : {base_score:.2f}.",
                    (
                        "Statut Probable : la confirmation finale relève de la revue de "
                        "l'analyste (RF-12)."
                    ),
                ],
                ensure_ascii=False,
            )
            session.add(finding)
            session.flush()
            session.add(
                Evidence(
                    finding_id=finding.id,
                    evidence_type=EvidenceType.NOTE,
                    content_text=evidence_text,
                )
            )
            findings.append(
                FindingInfo(
                    title=finding.title,
                    severity=finding.severity,
                    category=finding.category,
                    matched_at=finding.matched_at,
                )
            )

    return findings


def _probe_tls_observation(config: ScanConfig) -> dict:
    """Sonde TLS de la cible ; une défaillance n'interrompt pas le scan."""
    try:
        tls_info: TlsInfo = probe_tls(config.hostname, config.port)
    except TlsProbeError as exc:
        return {"error": str(exc)}
    return tls_info.to_dict()

