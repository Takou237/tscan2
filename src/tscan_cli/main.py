"""Interface en ligne de commande de Tscan (RF-31).

Commandes disponibles à ce stade : `version`, `init-db`, `import`,
`correlate`, `list`, `show`, `correct`.
Les commandes `scan` et `report` seront ajoutées avec les blocs fonctionnels
correspondants (semaines 7-8 et 9 du planning).
"""

from __future__ import annotations

import getpass
import json
import sys
from datetime import UTC, datetime
from pathlib import Path
from typing import Annotated

import typer

from tscan_core.correlation import run_correlation
from tscan_core.db import DEFAULT_DB_PATH, get_engine, get_session, init_db
from tscan_core.evidence import (
    DEFAULT_RETENTION_DAYS,
    export_finding_evidence,
    prune_evidence,
)
from tscan_core.history import (
    SUPPORTED_GROUP_BY,
    compute_diff,
    compute_fp_stats,
    compute_target_diff,
    reindex_fingerprints,
    render_diff_json,
    render_diff_markdown,
    render_diff_table,
    render_stats_json,
    render_stats_markdown,
    render_stats_table,
)
from tscan_core.i18n import set_language
from tscan_core.importers import SUPPORTED_FORMATS, UnsupportedFormatError, import_file
from tscan_core.importers.acunetix import AcunetixParseError
from tscan_core.importers.burp import BurpParseError
from tscan_core.importers.defectdojo import DefectDojoParseError
from tscan_core.importers.nessus import NessusParseError
from tscan_core.importers.nuclei import NucleiParseError
from tscan_core.importers.reobserve_service import REOBERVE_CRAWL_MAX_PAGES, reobserve_imported_scan
from tscan_core.importers.sarif_import import SarifParseError
from tscan_core.importers.zap import ZapParseError
from tscan_core.knowledge_base import (
    UpdateManagerError,
    apply_whitelist,
    check_kev,
    get_epss_cached,
    lookup_component,
    update_epss_for_cves,
    update_kev_catalog,
)
from tscan_core.models import AuthProfile, Engagement, Finding, FindingStatus, Scan, Target
from tscan_core.notifications import (
    SUPPORTED_CHANNELS,
    SUPPORTED_EVENTS,
    create_notification_rule,
    flush_notification_queue,
    list_notification_rules,
    remove_notification_rule,
)
from tscan_core.recon.client import ReconError, create_http_client
from tscan_core.reporting import (
    SEVERITY_ORDER,
    SUPPORTED_REPORT_FORMATS,
    generate_report,
    render_report,
)
from tscan_core.rule_engine import (
    DEFAULT_RULES_DIR,
    PackError,
    install_pack,
    load_rules,
    verify_pack,
)
from tscan_core.scan.auth import (
    SUPPORTED_AUTH_TYPES,
    AuthError,
    AuthSessionManager,
    create_auth_profile,
    get_auth_profile,
)
from tscan_core.scan.blocking import detect_target_blocking
from tscan_core.scan.config import ScanConfig, ScanConfigError
from tscan_core.scan.orchestrator import run_recon_scan
from tscan_core.scan.scheduler import (
    create_schedule,
    list_schedules,
    remove_schedule,
    run_daemon,
    run_due_schedules,
)
from tscan_core.scan.scope import create_engagement, create_target
from tscan_core.status import correct_status_manually


def _force_utf8_stdio() -> None:
    """Force l'encodage UTF-8 de stdout/stderr.

    Sous Windows, la console et les sorties redirigées (pipe, fichier) sont
    en cp1252 par défaut : tout accent français au-delà du jeu cp1252
    («\u00a0≤\u00a0», «\u00a0→\u00a0», emoji...) fait planter la CLI avec
    UnicodeEncodeError au milieu d'une commande (ES-05 : journalisation
    fiable). Le forçage est silencieux si le flux ne le permet pas.
    """
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure is None:
            continue
        try:
            reconfigure(encoding="utf-8")
        except (ValueError, OSError):
            pass


_force_utf8_stdio()

app = typer.Typer(
    name="tscan",
    help="Tscan --- analyse, corrélation et validation de vulnérabilités de sécurité.",
)


@app.callback()
def main_callback(
    lang: Annotated[
        str | None,
        typer.Option("--lang", help="Langue d'interface : fr, en ou pseudo (LOT-17)."),
    ] = None,
) -> None:
    """Configure la langue active avant exécution de la sous-commande."""
    set_language(lang)
db_app = typer.Typer(help="Opérations de maintenance sur la base locale.")
app.add_typer(db_app, name="db")
rules_app = typer.Typer(help="Gestion des packs de règles YAML (LOT-09).")
app.add_typer(rules_app, name="rules")
evidence_app = typer.Typer(help="Export HAR 1.2, captures et purge des preuves (LOT-06).")
app.add_typer(evidence_app, name="evidence")
target_app = typer.Typer(help="Gestion des cibles enregistrées (LOT-11).")
app.add_typer(target_app, name="target")
engagement_app = typer.Typer(help="Gestion des engagements et périmètres autorisés (LOT-11).")
app.add_typer(engagement_app, name="engagement")
auth_app = typer.Typer(help="Profils d'authentification pour scans authentifiés (LOT-10).")
app.add_typer(auth_app, name="auth")
schedule_app = typer.Typer(help="Planification de scans récurrents (LOT-12).")
app.add_typer(schedule_app, name="schedule")
notify_app = typer.Typer(help="Règles et file de notifications (LOT-12).")
app.add_typer(notify_app, name="notify")


@schedule_app.command("add")
def schedule_add(
    target: Annotated[str, typer.Option("--target", "-t", help="URL cible à planifier.")],
    frequency: Annotated[str, typer.Option("--frequency", help="hourly, daily ou weekly.")] = "daily",
    interval_minutes: Annotated[
        int | None, typer.Option("--interval-minutes", help="Intervalle personnalisé en minutes.")
    ] = None,
    engagement_id: Annotated[int | None, typer.Option("--engagement")] = None,
    auth_profile_id: Annotated[int | None, typer.Option("--auth")] = None,
) -> None:
    """Ajoute une planification de scan (LOT-12)."""
    engine = get_engine()
    init_db(engine)
    with get_session(engine) as session:
        sched = create_schedule(
            session,
            target=target,
            frequency=frequency,
            interval_minutes=interval_minutes,
            engagement_id=engagement_id,
            auth_profile_id=auth_profile_id,
        )
        typer.echo(f"Planification #{sched.id} créée pour {sched.target} ({sched.frequency}).")


@schedule_app.command("list")
def schedule_list() -> None:
    """Liste les planifications enregistrées."""
    engine = get_engine()
    init_db(engine)
    with get_session(engine) as session:
        items = list_schedules(session)
        if not items:
            typer.echo("Aucune planification.")
            return
        for s in items:
            typer.echo(
                f"#{s.id:<4} target={s.target} freq={s.frequency} enabled={s.enabled} next={s.next_run_at}"
            )


@schedule_app.command("remove")
def schedule_remove(schedule_id: Annotated[int, typer.Argument()]) -> None:
    """Supprime une planification."""
    engine = get_engine()
    init_db(engine)
    with get_session(engine) as session:
        if not remove_schedule(session, schedule_id):
            typer.echo(f"Planification #{schedule_id} introuvable.", err=True)
            raise typer.Exit(code=1)
    typer.echo(f"Planification #{schedule_id} supprimée.")


@schedule_app.command("run-due")
def schedule_run_due(
    offline: Annotated[bool, typer.Option("--offline", help="Mettre les notifications en file sans envoi.")] = False,
) -> None:
    """Exécute les planifications arrivées à échéance."""
    engine = get_engine()
    init_db(engine)
    with get_session(engine) as session:
        res = run_due_schedules(session, offline=offline)
        typer.echo(f"{len(res)} planification(s) traitée(s).")


@schedule_app.command("daemon")
def schedule_daemon(
    poll_interval: Annotated[float, typer.Option("--poll-interval")] = 60.0,
    max_iterations: Annotated[int | None, typer.Option("--max-iterations")] = None,
    offline: Annotated[bool, typer.Option("--offline")] = False,
) -> None:
    """Démarre la boucle locale de planification (Ctrl+C pour arrêter)."""
    engine = get_engine()
    init_db(engine)
    count = run_daemon(
        lambda: get_session(engine),
        poll_interval=poll_interval,
        max_iterations=max_iterations,
        offline=offline,
    )
    typer.echo(f"Démon arrêté après {count} cycle(s).")


@notify_app.command("add")
def notify_add(
    name: Annotated[str, typer.Option("--name", help="Nom de la règle.")],
    event: Annotated[str, typer.Option("--event", help=f"Événement : {', '.join(SUPPORTED_EVENTS)}.")],
    channel: Annotated[str, typer.Option("--channel", help=f"Canal : {', '.join(SUPPORTED_CHANNELS)}.")],
    url: Annotated[str | None, typer.Option("--url", help="URL webhook/Slack/Teams (ou env:...).")] = None,
    min_severity: Annotated[str, typer.Option("--min-severity")] = "low",
) -> None:
    """Ajoute une règle de notification (LOT-12)."""
    engine = get_engine()
    init_db(engine)
    cfg = {"url": url} if url else {}
    with get_session(engine) as session:
        rule = create_notification_rule(
            session,
            name=name,
            event=event,
            channel_type=channel,
            config=cfg,
            min_severity=min_severity,
        )
        typer.echo(f"Règle #{rule.id} créée ({rule.name} -> {rule.channel_type}).")


@notify_app.command("list")
def notify_list() -> None:
    """Liste les règles de notification."""
    engine = get_engine()
    init_db(engine)
    with get_session(engine) as session:
        items = list_notification_rules(session)
        if not items:
            typer.echo("Aucune règle de notification.")
            return
        for r in items:
            typer.echo(f"#{r.id:<4} {r.name} event={r.event} channel={r.channel_type} min={r.min_severity}")


@notify_app.command("remove")
def notify_remove(rule_id: Annotated[int, typer.Argument()]) -> None:
    """Supprime une règle de notification."""
    engine = get_engine()
    init_db(engine)
    with get_session(engine) as session:
        if not remove_notification_rule(session, rule_id):
            typer.echo(f"Règle #{rule_id} introuvable.", err=True)
            raise typer.Exit(code=1)
    typer.echo(f"Règle #{rule_id} supprimée.")


@notify_app.command("flush")
def notify_flush() -> None:
    """Tente l'envoi des notifications en attente."""
    engine = get_engine()
    init_db(engine)
    with get_session(engine) as session:
        stats = flush_notification_queue(session)
        typer.echo(
            f"Notifications : {stats['sent']} envoyée(s), "
            f"{stats['deferred']} différée(s), {stats['failed']} en échec."
        )


@auth_app.command("add")
def auth_add(
    name: Annotated[str, typer.Option("--name", help="Nom unique du profil.")],
    auth_type: Annotated[
        str,
        typer.Option("--type", help=f"Type : {', '.join(sorted(SUPPORTED_AUTH_TYPES))}."),
    ],
    target: Annotated[str, typer.Option("--target", help="URL ou motif de cible associé.")],
    secret_ref: Annotated[
        str,
        typer.Option("--secret-ref", help="Référence `env:VAR` ou `keyring:service/user` (jamais en clair)."),
    ],
    login_url: Annotated[str | None, typer.Option("--login-url", help="URL de connexion (`form` ou vérif).")] = None,
    username_ref: Annotated[str | None, typer.Option("--username-ref", help="Identifiant ou `env:VAR`.")] = None,
    username_field: Annotated[str | None, typer.Option("--username-field", help="Champ formulaire utilisateur.")] = None,
    password_field: Annotated[str | None, typer.Option("--password-field", help="Champ formulaire mot de passe.")] = None,
    header_name: Annotated[str | None, typer.Option("--header-name", help="Nom d'en-tête ou de cookie.")] = None,
    success_rule: Annotated[
        str | None,
        typer.Option("--success-rule", help="Règle de succès : status:200, redirect:/app, regex:..., selector:..."),
    ] = None,
    ttl: Annotated[int, typer.Option("--ttl", help="Durée de session avant renouvellement (s).")] = 1800,
) -> None:
    """Enregistre un profil d'authentification sans stocker de secret en clair (LOT-10)."""
    engine = get_engine()
    init_db(engine)
    with get_session(engine) as session:
        try:
            prof = create_auth_profile(
                session,
                name=name,
                auth_type=auth_type,
                target_pattern=target,
                secret_ref=secret_ref,
                login_url=login_url,
                username_field=username_field,
                password_field=password_field,
                username_ref=username_ref,
                header_name=header_name,
                success_rule=success_rule,
                ttl_seconds=ttl,
            )
        except AuthError as exc:
            typer.echo(f"Erreur : {exc}", err=True)
            raise typer.Exit(code=1) from exc
        typer.echo(f"Profil #{prof.id} créé : {prof.name} ({prof.auth_type}, secret={prof.secret_ref}).")


@auth_app.command("list")
def auth_list() -> None:
    """Liste les profils d'authentification enregistrés."""
    engine = get_engine()
    init_db(engine)
    with get_session(engine) as session:
        profiles = session.query(AuthProfile).order_by(AuthProfile.id.asc()).all()
        if not profiles:
            typer.echo("Aucun profil d'authentification enregistré.")
            return
        for p in profiles:
            typer.echo(f"#{p.id:<3} {p.name:<20} type={p.auth_type:<8} target={p.target_pattern} secret={p.secret_ref}")


@auth_app.command("test")
def auth_test(
    name_or_id: Annotated[str, typer.Argument(help="Nom ou identifiant du profil à tester.")],
    verify_tls: Annotated[bool, typer.Option("--verify-tls/--no-verify-tls")] = True,
) -> None:
    """Teste l'authentification d'un profil contre sa cible (sans lancer de scan)."""
    engine = get_engine()
    init_db(engine)
    with get_session(engine) as session:
        prof = get_auth_profile(session, name_or_id)
        if prof is None:
            typer.echo(f"Erreur : profil {name_or_id!r} introuvable.", err=True)
            raise typer.Exit(code=1)
        mgr = AuthSessionManager(prof)
        with create_http_client(verify_tls=verify_tls) as client:
            try:
                res = mgr.authenticate(client)
            except AuthError as exc:
                typer.echo(f"Erreur d'authentification : {exc}", err=True)
                raise typer.Exit(code=1) from exc
        typer.echo(f"Authentification OK ({res.profile_name} / {res.auth_type}) : {res.detail}")


@auth_app.command("remove")
def auth_remove(name_or_id: Annotated[str, typer.Argument(help="Nom ou identifiant du profil.")]) -> None:
    """Supprime un profil d'authentification."""
    engine = get_engine()
    init_db(engine)
    with get_session(engine) as session:
        prof = get_auth_profile(session, name_or_id)
        if prof is None:
            typer.echo(f"Erreur : profil {name_or_id!r} introuvable.", err=True)
            raise typer.Exit(code=1)
        pid, pname = prof.id, prof.name
        session.delete(prof)
        session.commit()
    typer.echo(f"Profil #{pid} ({pname}) supprimé.")


def _parse_iso_dt(raw: str) -> datetime:
    """Parse une date/heure ISO-8601 (ajoute UTC si naïve)."""
    dt = datetime.fromisoformat(raw.strip())
    return dt.replace(tzinfo=UTC) if dt.tzinfo is None else dt


def _parse_scope_rule_spec(rule_type: str, spec: str) -> tuple[str, str, str, int | None]:
    """Parse `<pattern_type>:<pattern>[:<port>]` (ex: `host:example.com`, `path_prefix:/api`)."""
    parts = spec.split(":", 2)
    if len(parts) < 2 or not parts[0] or not parts[1]:
        raise ValueError(
            f"Règle invalide {spec!r} : format attendu `<type>:<motif>` "
            "(ex: host:example.com, subdomain:example.com, path_prefix:/api)."
        )
    ptype = parts[0].strip()
    if ptype not in ("host", "subdomain", "path_prefix", "url_prefix"):
        raise ValueError(f"Type de règle inconnu {ptype!r}.")
    if ptype == "url_prefix":
        return rule_type, ptype, spec.split(":", 1)[1].strip(), None
    pattern = parts[1].strip()
    port: int | None = None
    if len(parts) == 3 and parts[2].strip():
        port = int(parts[2].strip())
    return rule_type, ptype, pattern, port


@target_app.command("add")
def target_add(
    url: Annotated[str, typer.Argument(help="URL de la cible (http/https).")],
    tags: Annotated[str | None, typer.Option("--tags", help="Étiquettes séparées par des virgules.")] = None,
    criticality: Annotated[
        str, typer.Option("--criticality", help="Criticité : low, medium, high, critical.")
    ] = "medium",
    owner: Annotated[str | None, typer.Option("--owner", help="Propriétaire / équipe responsable.")] = None,
) -> None:
    """Enregistre une cible normalisée en base (LOT-11)."""
    engine = get_engine()
    init_db(engine)
    with get_session(engine) as session:
        try:
            tgt = create_target(session, url, tags=tags, criticality=criticality, owner=owner)
        except (ValueError, ScanConfigError) as exc:
            typer.echo(f"Erreur : {exc}", err=True)
            raise typer.Exit(code=1) from exc
        typer.echo(f"Cible #{tgt.id} enregistrée : {tgt.url} (hôte={tgt.host}, criticité={tgt.criticality}).")


@target_app.command("list")
def target_list() -> None:
    """Liste les cibles enregistrées."""
    engine = get_engine()
    init_db(engine)
    with get_session(engine) as session:
        targets = session.query(Target).order_by(Target.id.asc()).all()
        if not targets:
            typer.echo("Aucune cible enregistrée.")
            return
        for tgt in targets:
            typer.echo(f"#{tgt.id:<3} {tgt.url} [{tgt.criticality}] owner={tgt.owner or '-'} tags={tgt.tags or '-'}")


@target_app.command("show")
def target_show(target_id: int) -> None:
    """Affiche le détail d'une cible."""
    engine = get_engine()
    init_db(engine)
    with get_session(engine) as session:
        tgt = session.get(Target, target_id)
        if tgt is None:
            typer.echo(f"Erreur : cible #{target_id} introuvable.", err=True)
            raise typer.Exit(code=1)
        typer.echo(f"Cible #{tgt.id} : {tgt.url}")
        typer.echo(f"  Hôte       : {tgt.host}")
        typer.echo(f"  Criticité  : {tgt.criticality}")
        typer.echo(f"  Owner      : {tgt.owner or '-'}")
        typer.echo(f"  Tags       : {tgt.tags or '-'}")
        typer.echo(f"  Engagements: {len(tgt.engagements)}")


@target_app.command("remove")
def target_remove(target_id: int) -> None:
    """Supprime une cible enregistrée."""
    engine = get_engine()
    init_db(engine)
    with get_session(engine) as session:
        tgt = session.get(Target, target_id)
        if tgt is None:
            typer.echo(f"Erreur : cible #{target_id} introuvable.", err=True)
            raise typer.Exit(code=1)
        session.delete(tgt)
        session.commit()
    typer.echo(f"Cible #{target_id} supprimée.")


@engagement_app.command("add")
def engagement_add(
    mandate: Annotated[str, typer.Option("--mandate", help="Référence du mandat d'autorisation.")],
    client: Annotated[str, typer.Option("--client", help="Nom du client / entité.")],
    authorized_by: Annotated[str, typer.Option("--authorized-by", help="Auteur de l'autorisation.")],
    valid_from: Annotated[str, typer.Option("--valid-from", help="Date ISO de début.")],
    valid_until: Annotated[str, typer.Option("--valid-until", help="Date ISO de fin.")],
    target_id: Annotated[int | None, typer.Option("--target-id", help="Identifiant de la cible associée.")] = None,
    max_rps: Annotated[float | None, typer.Option("--max-rps", help="Débit maximal (req/s).")] = None,
    allow: Annotated[list[str] | None, typer.Option("--allow", help="Règle d'inclusion (<type>:<motif>).")] = None,
    exclude: Annotated[list[str] | None, typer.Option("--exclude", help="Règle d'exclusion (<type>:<motif>).")] = None,
    notes: Annotated[str | None, typer.Option("--notes", help="Notes complémentaires.")] = None,
) -> None:
    """Crée un engagement avec fenêtre de validité et règles de périmètre (LOT-11)."""
    engine = get_engine()
    init_db(engine)
    try:
        vf = _parse_iso_dt(valid_from)
        vu = _parse_iso_dt(valid_until)
        rules = [_parse_scope_rule_spec("allow", s) for s in (allow or [])]
        rules += [_parse_scope_rule_spec("exclude", s) for s in (exclude or [])]
    except ValueError as exc:
        typer.echo(f"Erreur : {exc}", err=True)
        raise typer.Exit(code=1) from exc

    with get_session(engine) as session:
        try:
            eng = create_engagement(
                session,
                mandate_ref=mandate,
                client_name=client,
                authorized_by=authorized_by,
                valid_from=vf,
                valid_until=vu,
                target_id=target_id,
                max_rps=max_rps,
                notes=notes,
                rules=rules,
            )
        except ValueError as exc:
            typer.echo(f"Erreur : {exc}", err=True)
            raise typer.Exit(code=1) from exc
        typer.echo(f"Engagement #{eng.id} créé : mandat={eng.mandate_ref} ({len(eng.scope_rules)} règle(s)).")


@engagement_app.command("list")
def engagement_list() -> None:
    """Liste les engagements enregistrés."""
    engine = get_engine()
    init_db(engine)
    with get_session(engine) as session:
        engs = session.query(Engagement).order_by(Engagement.id.asc()).all()
        if not engs:
            typer.echo("Aucun engagement enregistré.")
            return
        for eng in engs:
            typer.echo(
                f"#{eng.id:<3} {eng.mandate_ref} client={eng.client_name} "
                f"[{eng.valid_from.isoformat()} -> {eng.valid_until.isoformat()}]"
            )


@engagement_app.command("show")
def engagement_show(engagement_id: int) -> None:
    """Affiche le détail d'un engagement et ses règles de périmètre."""
    engine = get_engine()
    init_db(engine)
    with get_session(engine) as session:
        eng = session.get(Engagement, engagement_id)
        if eng is None:
            typer.echo(f"Erreur : engagement #{engagement_id} introuvable.", err=True)
            raise typer.Exit(code=1)
        typer.echo(f"Engagement #{eng.id} : {eng.mandate_ref}")
        typer.echo(f"  Client       : {eng.client_name}")
        typer.echo(f"  Autorisé par : {eng.authorized_by}")
        typer.echo(f"  Validité     : {eng.valid_from.isoformat()} -> {eng.valid_until.isoformat()}")
        typer.echo(f"  Cible ID     : {eng.target_id or '-'}")
        typer.echo(f"  Max RPS      : {eng.max_rps or '-'}")
        for rule in eng.scope_rules:
            port_s = f":{rule.port}" if rule.port is not None else ""
            typer.echo(f"  Règle        : {rule.rule_type} {rule.pattern_type}={rule.pattern}{port_s}")


@engagement_app.command("remove")
def engagement_remove(engagement_id: int) -> None:
    """Supprime un engagement."""
    engine = get_engine()
    init_db(engine)
    with get_session(engine) as session:
        eng = session.get(Engagement, engagement_id)
        if eng is None:
            typer.echo(f"Erreur : engagement #{engagement_id} introuvable.", err=True)
            raise typer.Exit(code=1)
        session.delete(eng)
        session.commit()
    typer.echo(f"Engagement #{engagement_id} supprimé.")


@evidence_app.command("export")
def evidence_export(
    finding_id: Annotated[int, typer.Argument(help="Identifiant du constat à exporter.")],
    screenshot: Annotated[
        bool,
        typer.Option("--screenshot", help="Tenter une capture d'écran (nécessite [capture])."),
    ] = False,
    output_dir: Annotated[
        Path | None,
        typer.Option("--output-dir", help="Répertoire racine de stockage des preuves."),
    ] = None,
    retention_days: Annotated[
        int,
        typer.Option("--retention-days", help="Durée de rétention inscrite au manifeste (jours)."),
    ] = DEFAULT_RETENTION_DAYS,
) -> None:
    """Exporte les preuves d'un constat au format HAR 1.2 + manifeste (LOT-06)."""
    engine = get_engine()
    init_db(engine)
    with get_session(engine) as session:
        try:
            res = export_finding_evidence(
                session,
                finding_id,
                include_screenshot=screenshot,
                retention_days=retention_days,
                evidence_root=output_dir,
            )
        except ValueError as exc:
            typer.echo(f"Erreur : {exc}", err=True)
            raise typer.Exit(code=1) from exc

    typer.echo(f"Preuves exportées dans {res.directory} ({res.entry_count} entrée(s) HAR).")
    for note in res.notes:
        typer.echo(f"Note : {note}")


@evidence_app.command("prune")
def evidence_prune(
    older_than: Annotated[
        int,
        typer.Option("--older-than", help="Supprimer les preuves plus anciennes que N jours."),
    ] = DEFAULT_RETENTION_DAYS,
    evidence_dir: Annotated[
        Path | None,
        typer.Option("--evidence-dir", help="Répertoire racine des preuves à purger."),
    ] = None,
) -> None:
    """Purge les preuves expirées et les références orphelines en base (LOT-06)."""
    engine = get_engine()
    init_db(engine)
    with get_session(engine) as session:
        try:
            res = prune_evidence(session, older_than_days=older_than, evidence_root=evidence_dir)
        except ValueError as exc:
            typer.echo(f"Erreur : {exc}", err=True)
            raise typer.Exit(code=1) from exc

    typer.echo(
        f"Purge effectuée (seuil {res.cutoff_iso}) : "
        f"{res.deleted_dirs} dossier(s), {res.deleted_files} fichier(s), "
        f"{res.removed_db_rows} entrée(s) en base."
    )


@rules_app.command("list")
def rules_list(
    pack_dir: Annotated[
        Path,
        typer.Option("--pack-dir", help="Répertoire du pack de règles."),
    ] = DEFAULT_RULES_DIR,
) -> None:
    """Liste les règles chargées depuis un pack."""
    rules = load_rules(pack_dir)
    typer.echo(f"{len(rules)} règle(s) dans {pack_dir} :")
    for rule in rules:
        typer.echo(f"  - {rule.id} [{rule.severity}] v{rule.version} : {rule.name}")


@rules_app.command("verify")
def rules_verify(
    pack_dir: Annotated[
        Path,
        typer.Option("--pack-dir", help="Répertoire du pack à vérifier."),
    ] = DEFAULT_RULES_DIR,
    public_key: Annotated[
        str | None,
        typer.Option("--public-key", help="Clé publique Ed25519 (hex) pour vérifier la signature."),
    ] = None,
) -> None:
    """Vérifie le manifeste, les empreintes SHA-256 et la signature optionnelle d'un pack."""
    try:
        res = verify_pack(pack_dir, public_key_hex=public_key)
    except PackError as exc:
        typer.echo(f"Erreur de vérification : {exc}", err=True)
        raise typer.Exit(code=1) from exc

    for warning in res.warnings:
        typer.echo(f"Avertissement : {warning}")
    sig_state = "vérifiée" if res.signature_checked else "ignorée (aucune clé)"
    typer.echo(
        f"Pack {res.manifest.name!r} v{res.manifest.version} valide "
        f"({res.verified_files} règle(s), signature {sig_state})."
    )


@rules_app.command("install")
def rules_install(
    source: Annotated[
        Path,
        typer.Option("--from", help="Dossier source du pack à installer."),
    ],
    dest: Annotated[
        Path,
        typer.Option("--to", help="Répertoire cible d'installation des packs."),
    ] = DEFAULT_RULES_DIR.parent / "rule_packs",
    public_key: Annotated[
        str | None,
        typer.Option("--public-key", help="Clé publique Ed25519 (hex) pour vérifier la signature."),
    ] = None,
) -> None:
    """Vérifie puis installe un pack de règles externe."""
    try:
        res = install_pack(source, dest, public_key_hex=public_key)
    except PackError as exc:
        typer.echo(f"Erreur d'installation : {exc}", err=True)
        raise typer.Exit(code=1) from exc

    for warning in res.warnings:
        typer.echo(f"Avertissement : {warning}")
    typer.echo(
        f"Pack {res.manifest.name!r} v{res.manifest.version} installé dans {dest / res.manifest.name}."
    )


@db_app.command("reindex-fingerprints")
def db_reindex_fingerprints() -> None:
    """Recalcule de façon idempotente les empreintes de constats (LOT-03)."""
    engine = get_engine()
    init_db(engine)
    with get_session(engine) as session:
        updated = reindex_fingerprints(session)
    typer.echo(f"Empreintes mises à jour : {updated} constat(s).")


@app.command()
def version() -> None:
    """Affiche la version de Tscan."""
    from importlib.metadata import PackageNotFoundError
    from importlib.metadata import version as pkg_version

    try:
        ver = pkg_version("tscan")
    except PackageNotFoundError:
        ver = "0.3.0"
    typer.echo(f"Tscan {ver}")


@app.command("init-db")
def init_db_command() -> None:
    """Initialise la base de données locale (crée les tables si nécessaire)."""
    engine = get_engine()
    init_db(engine)
    typer.echo(f"Base de données initialisée : {DEFAULT_DB_PATH}")


@app.command("import")
def import_command(
    file: Annotated[Path, typer.Argument(help="Fichier de résultats à importer.")],
    target: Annotated[
        str, typer.Option("--target", "-t", help="Libellé de la cible concernée par ce résultat.")
    ],
    format: Annotated[
        str,
        typer.Option(
            "--format",
            "-f",
            help=f"Format source : auto, {', '.join(SUPPORTED_FORMATS)}.",
        ),
    ] = "auto",
    rex: Annotated[
        bool,
        typer.Option(
            "--rex",
            help="Après l'import, lance une ré-observation active sur la cible et corrèle "
            "les constats importés avec le scan actif pour détecter d'éventuels faux positifs "
            "(autorisation implicite, ES-01 : fournir un import pour une cible vaut autorisation).",
        ),
    ] = False,
) -> None:
    """Importe un fichier de résultats externe (RF-01, RF-02)."""
    if not file.exists():
        typer.echo(f"Erreur : le fichier {file} n'existe pas.", err=True)
        raise typer.Exit(code=1)

    engine = get_engine()
    init_db(engine)

    try:
        with get_session(engine) as session:
            scan = import_file(session, source=format, target=target, file_path=file)
            count = len(scan.findings)
    except UnsupportedFormatError as exc:
        typer.echo(f"Erreur : {exc}", err=True)
        raise typer.Exit(code=1) from exc
    except (
        NucleiParseError,
        ZapParseError,
        NessusParseError,
        BurpParseError,
        SarifParseError,
        AcunetixParseError,
        DefectDojoParseError,
    ) as exc:
        typer.echo(f"Erreur d'analyse du fichier : {exc}", err=True)
        raise typer.Exit(code=1) from exc

    typer.echo(f"Import terminé : {count} résultat(s) importé(s) depuis {format} (scan #{scan.id}).")

    if rex:
        typer.echo(
            f"Ré-observation active (--rex) sur la cible {target!r} "
            f"(≤ {REOBERVE_CRAWL_MAX_PAGES} pages crawlées)…"
        )
        try:
            with get_session(engine) as session:
                outcome = reobserve_imported_scan(session, scan.id)
        except (ReconError, ScanConfigError) as exc:
            typer.echo(f"Ré-observation interrompue : {exc}", err=True)
            raise typer.Exit(code=1) from exc

        typer.echo(
            f"Ré-observation terminée (scan actif #{outcome.active_scan_id}) : "
            f"{outcome.total} constat(s) importé(s) — {outcome.reproduced} corroboré(s), "
            f"{outcome.potential_false_positives} potentiel(s) faux positif(s), "
            f"{outcome.not_reproducible} non concluant(s) (revue analytique requise, RF-12)."
        )
        if outcome.blocked:
            typer.echo(
                "⚠ AVERTISSEMENT : la cible a refusé la ré-observation active "
                f"({outcome.blocked_reason}). Le bilan est sous-estimé : peu de "
                "constats ont pu être produits pour comparer — réessayez plus "
                "tard ou depuis une autre adresse IP (ES-05).",
                err=True,
            )


@app.command("correlate")
def correlate_command(
    target: Annotated[
        str | None, typer.Option("--target", "-t", help="Limiter la corrélation à cette cible.")
    ] = None,
    rex: Annotated[
        bool,
        typer.Option(
            "--rex",
            help=(
                "Ré-observer par URL les constats importés non corroborés : une ressource "
                "introuvable (404/410) déclare le constat « potentiel faux positif » "
                "pendant la corrélation (RF-23). Best-effort : une panne réseau laisse "
                "les constats tel quels."
            ),
        ),
    ] = False,
) -> None:
    """Corrèle et score les résultats importés (RF-08, RF-09, RF-10)."""
    engine = get_engine()
    init_db(engine)

    with get_session(engine) as session:
        updated = run_correlation(session, target=target, reobserve=rex)

        if not updated:
            typer.echo("Aucun résultat à corréler.")
            return

        if rex:
            pfp = sum(
                1 for f in updated if f.status == FindingStatus.POTENTIAL_FALSE_POSITIVE
            )
            typer.echo(
                f"Ré-observation ciblée : {pfp} potentiel(s) faux positif(s) détecté(s) "
                "(ressource introuvable sur la cible)."
            )
        probable = sum(1 for f in updated if f.status == FindingStatus.PROBABLE)
        typer.echo(
            f"Corrélation terminée : {len(updated)} résultat(s) traité(s) "
            f"({probable} probable(s), {len(updated) - probable} en attente de revue)."
        )


@app.command("list")
def list_command(
    target: Annotated[str | None, typer.Option("--target", "-t")] = None,
    status: Annotated[str | None, typer.Option("--status", "-s", help="Filtrer par statut.")] = None,
    priority_review: Annotated[
        bool,
        typer.Option(
            "--priority-review",
            "--a-revoir",
            help="N'afficher que les constats à revoir en priorité (LOT-14).",
        ),
    ] = False,
) -> None:
    """Liste les résultats en base, avec filtres optionnels."""
    engine = get_engine()
    init_db(engine)

    with get_session(engine) as session:
        query = session.query(Finding)
        if target is not None:
            query = query.join(Finding.scan).filter_by(target=target)
        if status is not None:
            query = query.filter_by(status=FindingStatus(status))
        if priority_review:
            query = query.filter(Finding.review_priority == "high")
        findings = query.all()

        # Filtrage whitelist non destructif (knowledge/finding_whitelist.yaml) :
        # le bruit écarté reste en base, seul l'affichage est filtré.
        findings = apply_whitelist(findings)

        if not findings:
            typer.echo("Aucun résultat.")
            return

        for f in findings:
            score = f"{f.confidence_score:.2f}" if f.confidence_score is not None else "--"
            prio = " [À REVOIR]" if f.review_priority == "high" else ""
            corrob = f" corrob={f.corroboration_status}" if f.corroboration_status else ""
            typer.echo(
                f"#{f.id:<4} [{f.status.value:<25}] score={score:<5} "
                f"{f.severity:<8} {f.category:<25} {f.title}{prio}{corrob}"
            )


def _warn_if_target_blocked(outcome) -> None:
    """Avertit quand la cible a refusé le scan (racine 401/403/429, échec de
    la sonde racine) : le bilan est incomplet, il ne faut pas le lire comme
    un site sain (recon_json = source de vérité du diagnostic)."""
    blocked, reasons = detect_target_blocking(outcome.recon_observations)
    if blocked:
        typer.echo(
            "⚠ AVERTISSEMENT : la cible semble bloquer le scanner ("
            + "; ".join(reasons)
            + "). Le bilan ci-dessus est incomplet — réessayez plus tard ou "
            "depuis une autre adresse IP (ES-05).",
            err=True,
        )


@app.command("show")
def show_command(finding_id: int) -> None:
    """Affiche le détail d'un résultat : preuves et explication du score (RF-11)."""
    engine = get_engine()
    init_db(engine)

    with get_session(engine) as session:
        finding = session.get(Finding, finding_id)
        if finding is None:
            typer.echo(f"Erreur : aucun résultat avec l'identifiant {finding_id}.", err=True)
            raise typer.Exit(code=1)

        typer.echo(f"#{finding.id} -- {finding.title}")
        typer.echo(f"  Catégorie   : {finding.category}")
        typer.echo(f"  Gravité     : {finding.severity}")
        typer.echo(f"  Statut      : {finding.status.value}")
        typer.echo(f"  Score       : {finding.confidence_score}")
        from tscan_core.risk import compute_risk_v2

        risk_eval = compute_risk_v2(
            severity=finding.severity,
            auth_required=bool(finding.scan and getattr(finding.scan, "auth_profile_id", None)),
            created_at=finding.created_at,
            is_closed=(finding.status == FindingStatus.FALSE_POSITIVE),
        )
        sla_txt = (
            f" | SLA={risk_eval.sla.status} (échéance {risk_eval.sla.due_at.date().isoformat()})"
            if risk_eval.sla
            else ""
        )
        typer.echo(
            f"  Risque v{risk_eval.risk_model_version} : "
            f"{risk_eval.risk_score:.1f}/100 ({risk_eval.risk_band}){sla_txt}"
        )
        typer.echo(f"  Cible       : {finding.scan.target} (source : {finding.scan.source})")
        typer.echo(f"  Emplacement : {finding.matched_at}")

        if finding.score_explanation:
            typer.echo("  Explication du score :")
            for line in json.loads(finding.score_explanation):
                typer.echo(f"    - {line}")

        if finding.status_history:
            typer.echo("  Historique des statuts :")
            for entry in finding.status_history:
                old = entry.old_status.value if entry.old_status else "(aucun)"
                typer.echo(f"    - {old} -> {entry.new_status.value} par {entry.changed_by}")


@app.command("correct")
def correct_command(
    finding_id: int,
    status: Annotated[str, typer.Option("--status", "-s", help="Nouveau statut à appliquer.")],
    reason: Annotated[str | None, typer.Option("--reason", "-r")] = None,
) -> None:
    """Corrige manuellement le statut d'un résultat, avec historique (RF-12)."""
    engine = get_engine()
    init_db(engine)

    try:
        new_status = FindingStatus(status)
    except ValueError as exc:
        valid = ", ".join(s.value for s in FindingStatus)
        typer.echo(f"Erreur : statut inconnu {status!r}. Statuts valides : {valid}.", err=True)
        raise typer.Exit(code=1) from exc

    with get_session(engine) as session:
        finding = session.get(Finding, finding_id)
        if finding is None:
            typer.echo(f"Erreur : aucun résultat avec l'identifiant {finding_id}.", err=True)
            raise typer.Exit(code=1)

        old_status = finding.status.value
        # Décision humaine (RF-12 / ES-06) : ajuste le statut ET le score de
        # confiance. La confirmation est un verdict d'analyste — jamais du
        # moteur de scan.
        correct_status_manually(
            session, finding, new_status, changed_by=getpass.getuser(), reason=reason
        )

    typer.echo(f"Résultat #{finding_id} : statut corrigé de {old_status} vers {status}.")


@app.command("scan")
def scan_command(
    target: Annotated[str, typer.Argument(help="Cible autorisée (URL http/https, ES-01).")],
    authorized: Annotated[
        bool,
        typer.Option("--authorized", help="Confirmation explicite que la cible est autorisée (déprécié si --engagement)."),
    ] = False,
    engagement: Annotated[
        int | None,
        typer.Option("--engagement", help="Identifiant d'un engagement actif autorisant ce scan (LOT-11)."),
    ] = None,
    auth: Annotated[
        str | None,
        typer.Option("--auth", help="Nom ou ID du profil d'authentification à utiliser (LOT-10)."),
    ] = None,
    max_duration: Annotated[
        int | None,
        typer.Option("--max-duration", "-d", help="Durée maximale du scan en secondes. Par défaut (omise) : aucun plafond — le scan s'arrête quand le crawl a épuisé les pages ou via Ctrl+C (parité OWASP ZAP)."),
    ] = None,
    max_depth: Annotated[
        int, typer.Option("--max-depth", help="Profondeur maximale de crawl (parité ZAP : par défaut, sans borne).")
    ] = 0,
    max_pages: Annotated[
        int | None,
        typer.Option("--max-pages", help="Nombre maximal de pages crawlées. Par défaut : 40 (durée prévisible). 0 = sans borne (crawl exhaustif, parité OWASP ZAP)."),
    ] = None,
    tests: Annotated[
        str | None,
        typer.Option("--tests", help="Restreindre aux types de test listés (séparés par des virgules). Sans cette option, toutes les détections non destructives sont exécutées."),
    ] = None,
    request_delay: Annotated[
        float,
        typer.Option("--delay", help="Délai en secondes entre chaque requête envoyée à la cible (limitation de débit, évite les timeouts)."),
    ] = 0.05,
    ajax_spider: Annotated[
        bool,
        typer.Option("--ajax-spider", help="Activer l'AJAX Spider (Playwright Chromium headless) pour explorer les SPA / routes JavaScript."),
    ] = False,
    ajax_max_pages: Annotated[
        int,
        typer.Option("--ajax-max-pages", help="Nombre maximal de pages explorées par l'AJAX Spider (défaut : 20)."),
    ] = 20,
    unsafe: Annotated[
        bool,
        typer.Option("--unsafe", help="Activer le mode potentiellement destructif (POST/PUT/DELETE, ES-03). Exige --confirm-unsafe."),
    ] = False,
    confirm_unsafe: Annotated[
        bool,
        typer.Option("--confirm-unsafe", help="Confirmation explicite requise avec --unsafe (ES-03)."),
    ] = False,
) -> None:
    """Lance un scan actif autorisé (RF-15 à RF-23).

    Exige `--authorized` (ES-01) : sans confirmation explicite, aucun scan ne
    part. Par défaut, le scan lance la reconnaissance, le fingerprinting et
    TOUTES les familles de détection non destructives (en-têtes, clickjacking,
    BAC, composants, XSS, CSRF, SQLi, fichiers sensibles, listing, CORS, TLS).
    Le périmètre peut être restreint par `--tests` (ES-02) ; le mode sécurisé
    non destructif est la valeur par défaut (ES-03).

    Le crawl explore un échantillon borné de pages (40 max par défaut) pour
    garder une durée prévisible (ES-02) ; le scan peut être interrompu à tout
    moment par Ctrl+C (les constats déjà trouvés sont conservés).
    """
    engine = get_engine()
    init_db(engine)

    allowed_tests = None
    if tests is not None:
        allowed_tests = frozenset(part.strip() for part in tests.split(",") if part.strip())

    try:
        config_kwargs: dict = {
            "target": target,
            "authorized": authorized,
            "engagement_id": engagement,
            "auth_profile": auth,
            "max_depth": max(1, max_depth) if max_depth and max_depth >= 1 else 1,
        }
        if max_duration is not None:
            config_kwargs["max_duration_seconds"] = max_duration
        if max_depth:
            # --max-depth borne la profondeur de crawl ; 0 (défaut) = sans borne.
            config_kwargs["crawl_max_depth"] = max_depth
        if max_pages is not None:
            # --max-pages borne le nombre de pages crawlées ; 0 = sans borne
            # (crawl exhaustif, parité ZAP) ; omis = défaut de 40.
            config_kwargs["crawl_max_pages"] = max_pages if max_pages > 0 else None
        if allowed_tests is not None:
            config_kwargs["allowed_tests"] = allowed_tests
        if ajax_spider:
            config_kwargs["ajax_spider"] = True
            config_kwargs["ajax_max_pages"] = ajax_max_pages
        if unsafe:
            config_kwargs["safe_mode"] = False
            config_kwargs["unsafe_confirmed"] = confirm_unsafe
        config = ScanConfig(**config_kwargs)
    except ScanConfigError as exc:
        typer.echo(f"Erreur : {exc}", err=True)
        raise typer.Exit(code=1) from exc

    # Interruption manuelle (Ctrl+C) : un gestionnaire de signal lève le
    # drapeau ScanInterrupt ; le scan s'arrête proprement aux points d'arrêt
    # (parité OWASP ZAP), quand le crawl n'a pas encore atteint l'épuisement.
    import signal

    from tscan_core.scan.interrupt import ScanInterrupt

    interrupt = ScanInterrupt()

    def _on_sigint(signum, frame):
        interrupt.stop()

    previous_sigint = signal.getsignal(signal.SIGINT)
    signal.signal(signal.SIGINT, _on_sigint)

    try:
        with get_session(engine) as session:
            try:
                outcome = run_recon_scan(
                    session,
                    config,
                    request_delay=max(0.0, request_delay),
                    interrupt=interrupt,
                )
            except ScanConfigError as exc:
                typer.echo(f"Erreur : {exc}", err=True)
                raise typer.Exit(code=1) from exc
            except ReconError as exc:
                typer.echo(f"Erreur de scan : {exc}", err=True)
                raise typer.Exit(code=1) from exc
    finally:
        signal.signal(signal.SIGINT, previous_sigint)

    if outcome.interrupted:
        typer.echo(
            f"Scan actif #{outcome.scan_id} interrompu par l'utilisateur après "
            f"{outcome.duration_seconds:.1f}s — {len(outcome.findings)} constat(s) "
            "déjà enregistré(s)."
        )
    else:
        typer.echo(
            f"Scan actif #{outcome.scan_id} terminé en {outcome.duration_seconds:.1f}s "
            f"sur {outcome.target}."
        )
    if outcome.findings:
        pfp_visibility = (
            f" ({outcome.visible_potential_false_positives} affiché(s), "
            f"{outcome.filtered_potential_false_positives} masqué(s) par la whitelist)"
            if outcome.filtered_potential_false_positives
            else ""
        )
        typer.echo(
            f"Bilan des statuts : {outcome.reproduced} constat(s) "
            f"reproductible(s), {outcome.potential_false_positives} potentiel(s) "
            f"faux positif(s){pfp_visibility}. Aucun constat n'est automatiquement Confirmé : "
            "la confirmation finale relève de la revue de l'analyste (RF-12)."
        )
    _warn_if_target_blocked(outcome)

    if outcome.technologies:
        typer.echo("Technologies détectées :")
        for tech in outcome.technologies:
            version = f" {tech.version}" if tech.version else ""
            typer.echo(f"  - {tech.label}{version}")

    if outcome.findings:
        ordered = sorted(
            outcome.findings,
            key=lambda f: _severity_rank(f.severity),
        )
        typer.echo(f"Résultats de sécurité ({len(outcome.findings)}) :")
        for finding in ordered:
            typer.echo(
                f"  [{finding.severity}] {finding.title}  ({finding.matched_at})"
            )
    else:
        typer.echo("Aucun résultat de sécurité détecté.")


@app.command("lookup-cve")
def lookup_cve_command(
    component: Annotated[str, typer.Argument(help="Composant (ex : 'jquery 1.11.0' ou une chaîne à chercher).")],
    offline: Annotated[
        bool,
        typer.Option("--offline", help="Ne lire que le cache local (aucun appel réseau, ES-09)."),
    ] = False,
) -> None:
    """Recherche les CVE connues pour un composant (RF-18, RF-33).

    Interroge NVD à la demande et met le résultat en cache local (réutilisable
    hors-ligne ensuite). `--offline` ne lit que le cache, sans accéder au réseau.
    """
    engine = get_engine()
    init_db(engine)

    with get_session(engine) as session:
        try:
            records = lookup_component(session, component, allow_network=not offline)
        except UpdateManagerError as exc:
            typer.echo(f"Erreur : {exc}", err=True)
            raise typer.Exit(code=1) from exc

        if not records:
            typer.echo(f"Aucune CVE connue pour {component!r}.")
            return

        typer.echo(f"{len(records)} CVE trouvée(s) pour {component!r} :")
        for record in records:
            severity = f" [{record.cvss_severity}]" if record.cvss_severity else ""
            score = f" (CVSS {record.cvss_score})" if record.cvss_score is not None else ""
            kev_tag = " [KEV]" if check_kev(session, record.cve_id) is not None else ""
            epss_row = get_epss_cached(session, record.cve_id)
            epss_tag = ""
            if epss_row is not None and epss_row.epss_score is not None:
                pct = (
                    f", {epss_row.percentile * 100:.0f}e pct"
                    if epss_row.percentile is not None
                    else ""
                )
                dt = epss_row.score_date or (
                    epss_row.fetched_at.date().isoformat() if epss_row.fetched_at else ""
                )
                dt_txt = f", maj {dt}" if dt else ""
                epss_tag = f" [EPSS {epss_row.epss_score:.3f}{pct}{dt_txt}]"
            desc = (record.description or "")[:120]
            typer.echo(f"  - {record.cve_id}{severity}{score}{kev_tag}{epss_tag} : {desc}")


@app.command("update-kev")
def update_kev_command() -> None:
    """Synchronise intégralement le catalogue CISA KEV en local (RF-34).

    Action explicite (ES-09) : Tscan ne contacte jamais CISA automatiquement.
    """
    engine = get_engine()
    init_db(engine)

    with get_session(engine) as session:
        try:
            count = update_kev_catalog(session)
        except UpdateManagerError as exc:
            typer.echo(f"Erreur : {exc}", err=True)
            raise typer.Exit(code=1) from exc

    typer.echo(f"Catalogue CISA KEV synchronisé : {count} entrée(s) en local.")


@app.command("update-epss")
def update_epss_command(
    cve: Annotated[
        list[str] | None,
        typer.Option("--cve", help="Identifiant(s) CVE ciblé(s) (sinon toutes les CVE en base)."),
    ] = None,
    force: Annotated[
        bool,
        typer.Option("--force", help="Ignorer le TTL de 24 h et réinterroger l'API EPSS."),
    ] = False,
) -> None:
    """Met à jour les scores EPSS en cache local (action explicite ES-09 / LOT-04)."""
    engine = get_engine()
    init_db(engine)

    with get_session(engine) as session:
        try:
            count = update_epss_for_cves(session, cve_ids=cve, force=force)
        except UpdateManagerError as exc:
            typer.echo(f"Erreur : {exc}", err=True)
            raise typer.Exit(code=1) from exc

    typer.echo(f"Scores EPSS mis à jour : {count} entrée(s) en local.")


@app.command("report")
def report_command(
    target: Annotated[
        str | None, typer.Option("--target", "-t", help="Limiter le rapport à cette cible.")
    ] = None,
    format: Annotated[
        str,
        typer.Option(
            "--format",
            "-f",
            help=f"Format d'export : {', '.join(SUPPORTED_REPORT_FORMATS)}.",
        ),
    ] = "html",
    output: Annotated[
        Path | None, typer.Option("--output", "-o", help="Fichier de sortie.")
    ] = None,
    lang: Annotated[
        str | None, typer.Option("--lang", help="Langue du rapport : fr, en ou pseudo (LOT-17).")
    ] = None,
) -> None:
    """Génère un rapport de sécurité (RF-27 à RF-29, LOT-01), export HTML, Markdown ou PDF."""
    if lang is not None:
        set_language(lang)
    engine = get_engine()
    init_db(engine)

    fmt = (format or "html").lower()
    if fmt not in SUPPORTED_REPORT_FORMATS:
        typer.echo(
            f"Erreur : format inconnu {format!r} (attendu {', '.join(SUPPORTED_REPORT_FORMATS)}).",
            err=True,
        )
        raise typer.Exit(code=1)
    if fmt == "pdf" and output is None:
        typer.echo("Erreur : le format PDF nécessite l'option --output <fichier.pdf>.", err=True)
        raise typer.Exit(code=1)

    with get_session(engine) as session:
        report = generate_report(session, target=target)

    rendered = render_report(report, fmt)

    if isinstance(rendered, bytes):
        assert output is not None
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_bytes(rendered)
        typer.echo(f"Rapport PDF écrit dans {output} ({report.total_findings} résultat(s)).")
    elif output is None:
        typer.echo(rendered)
    else:
        output.write_text(rendered, encoding="utf-8")
        typer.echo(f"Rapport écrit dans {output} ({report.total_findings} résultat(s)).")


@app.command("diff")
def diff_command(
    target: Annotated[
        str | None, typer.Option("--target", "-t", help="Cible dont comparer les derniers scans.")
    ] = None,
    last: Annotated[
        int, typer.Option("--last", help="Compare le N-ième avant-dernier scan au dernier (défaut : 2).")
    ] = 2,
    from_scan: Annotated[
        int | None, typer.Option("--from-scan", help="Identifiant du scan de référence.")
    ] = None,
    to_scan: Annotated[
        int | None, typer.Option("--to-scan", help="Identifiant du scan récent.")
    ] = None,
    format: Annotated[
        str, typer.Option("--format", "-f", help="Format : 'table', 'json' ou 'markdown'.")
    ] = "table",
    severity: Annotated[str | None, typer.Option("--severity", help="Filtrer par gravité.")] = None,
    category: Annotated[str | None, typer.Option("--category", help="Filtrer par catégorie.")] = None,
    status: Annotated[str | None, typer.Option("--status", help="Filtrer par statut.")] = None,
    source: Annotated[str | None, typer.Option("--source", help="Filtrer par source.")] = None,
) -> None:
    """Compare deux scans en lecture seule (LOT-03)."""
    fmt = (format or "table").lower()
    if fmt not in ("table", "json", "markdown"):
        typer.echo(f"Erreur : format inconnu {format!r} (attendu 'table', 'json' ou 'markdown').", err=True)
        raise typer.Exit(code=1)

    parsed_status: FindingStatus | None = None
    if status is not None:
        try:
            parsed_status = FindingStatus(status)
        except ValueError as exc:
            typer.echo(f"Erreur : statut inconnu {status!r}.", err=True)
            raise typer.Exit(code=1) from exc

    engine = get_engine()
    init_db(engine)

    with get_session(engine) as session:
        if from_scan is not None and to_scan is not None:
            scan_a = session.get(Scan, from_scan)
            scan_b = session.get(Scan, to_scan)
            if scan_a is None or scan_b is None:
                typer.echo("Erreur : scan introuvable.", err=True)
                raise typer.Exit(code=1)
            diff_res = compute_diff(
                scan_a,
                scan_b,
                severity=severity,
                category=category,
                status=parsed_status,
                source=source,
            )
        elif target is not None:
            try:
                diff_res = compute_target_diff(
                    session,
                    target,
                    last=last,
                    severity=severity,
                    category=category,
                    status=parsed_status,
                    source=source,
                )
            except ValueError as exc:
                typer.echo(f"Erreur : {exc}", err=True)
                raise typer.Exit(code=1) from exc
        else:
            typer.echo("Erreur : spécifiez --target ou (--from-scan et --to-scan).", err=True)
            raise typer.Exit(code=1)

    if fmt == "json":
        typer.echo(render_diff_json(diff_res))
    elif fmt == "markdown":
        typer.echo(render_diff_markdown(diff_res))
    else:
        typer.echo(render_diff_table(diff_res))


@app.command("stats")
def stats_command(
    by: Annotated[
        str,
        typer.Option(
            "--by",
            help=f"Critère de regroupement : {', '.join(SUPPORTED_GROUP_BY)}.",
        ),
    ] = "rule",
    since: Annotated[
        str | None,
        typer.Option("--since", help="Date ISO de début (ex : 2026-12-01)."),
    ] = None,
    format: Annotated[
        str, typer.Option("--format", "-f", help="Format : 'table', 'json' ou 'markdown'.")
    ] = "table",
    wilson: Annotated[
        bool,
        typer.Option("--wilson", help="Inclut l'intervalle de confiance de Wilson à 95 %."),
    ] = False,
) -> None:
    """Affiche les statistiques de faux positifs par règle/statut/cible/gravité (LOT-05)."""
    from datetime import datetime

    fmt = (format or "table").lower()
    if fmt not in ("table", "json", "markdown"):
        typer.echo(
            f"Erreur : format inconnu {format!r} (attendu 'table', 'json' ou 'markdown').",
            err=True,
        )
        raise typer.Exit(code=1)

    since_dt = None
    if since is not None:
        try:
            since_dt = datetime.fromisoformat(since)
        except ValueError as exc:
            typer.echo(f"Erreur : date --since invalide {since!r} (attendu ISO-8601).", err=True)
            raise typer.Exit(code=1) from exc

    engine = get_engine()
    init_db(engine)
    with get_session(engine) as session:
        try:
            stats_rep = compute_fp_stats(session, by=by, since=since_dt, include_wilson=wilson)
        except ValueError as exc:
            typer.echo(f"Erreur : {exc}", err=True)
            raise typer.Exit(code=1) from exc

    if fmt == "json":
        typer.echo(render_stats_json(stats_rep))
    elif fmt == "markdown":
        typer.echo(render_stats_markdown(stats_rep))
    else:
        typer.echo(render_stats_table(stats_rep))


def _severity_rank(severity: str) -> int:
    """Ordre d'affichage d'une gravité, de la plus critique à la plus faible."""
    try:
        return SEVERITY_ORDER.index(severity.lower())
    except ValueError:
        return len(SEVERITY_ORDER)


if __name__ == "__main__":
    app()
