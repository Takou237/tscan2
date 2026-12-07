"""Internationalisation FR/EN et pseudo-locale pour Tscan (LOT-17)."""

from __future__ import annotations

import gettext
import os
from datetime import date, datetime
from functools import lru_cache
from pathlib import Path

import yaml
from PySide6.QtCore import QObject, QTranslator

from tscan_core.app_paths import data_root

SUPPORTED_LANGUAGES = ("fr", "en", "pseudo")
DEFAULT_LANGUAGE = "fr"

_CURRENT_LANGUAGE = DEFAULT_LANGUAGE

_CATALOGS: dict[str, dict[str, str]] = {
    "fr": {
        "app.title": "Tscan — Plateforme de sécurité web",
        "report.title": "Rapport de sécurité Tscan",
        "report.generated_at": "Généré le",
        "report.executive_summary": "Résumé exécutif global",
        "report.total_findings": "Nombre total de résultats",
        "report.by_severity": "Par gravité",
        "report.by_status": "Par statut",
        "report.target_section": "Cible",
        "report.findings_count": "résultat(s)",
        "report.severity": "Gravité",
        "report.status": "Statut",
        "report.score": "Score",
        "report.risk": "Risque",
        "report.category": "Catégorie",
        "report.location": "Emplacement",
        "report.recommendation": "Recommandation",
        "report.references": "Références",
        "report.evidences": "Preuves",
        "report.history": "Historique du statut",
        "report.no_findings": "Aucun résultat enregistré en base.",
        "sev.critical": "Critique",
        "sev.high": "Élevée",
        "sev.medium": "Moyenne",
        "sev.low": "Faible",
        "sev.info": "Information",
        "sev.other": "Autre",
        "status.confirmed": "Confirmé",
        "status.probable": "Probable",
        "status.potential_false_positive": "Potentiel faux positif",
        "status.false_positive": "Faux positif",
        "status.unvalidated": "Non validé",
        "cli.no_results": "Aucun résultat.",
        "gui.filter.priority_review": "À revoir en priorité",
    },
    "en": {
        "app.title": "Tscan — Web Security Platform",
        "report.title": "Tscan Security Report",
        "report.generated_at": "Generated on",
        "report.executive_summary": "Global Executive Summary",
        "report.total_findings": "Total findings",
        "report.by_severity": "By severity",
        "report.by_status": "By status",
        "report.target_section": "Target",
        "report.findings_count": "finding(s)",
        "report.severity": "Severity",
        "report.status": "Status",
        "report.score": "Score",
        "report.risk": "Risk",
        "report.category": "Category",
        "report.location": "Location",
        "report.recommendation": "Recommendation",
        "report.references": "References",
        "report.evidences": "Evidences",
        "report.history": "Status history",
        "report.no_findings": "No findings recorded in database.",
        "sev.critical": "Critical",
        "sev.high": "High",
        "sev.medium": "Medium",
        "sev.low": "Low",
        "sev.info": "Info",
        "sev.other": "Other",
        "status.confirmed": "Confirmed",
        "status.probable": "Probable",
        "status.potential_false_positive": "Potential false positive",
        "status.false_positive": "False positive",
        "status.unvalidated": "Unvalidated",
        "cli.no_results": "No results.",
        "gui.filter.priority_review": "Priority review",
    },
}


class _DictTranslations(gettext.NullTranslations):
    """Adaptateur gettext léger adossé au catalogue interne."""

    def __init__(self, mapping: dict[str, str]) -> None:
        super().__init__()
        self._mapping = mapping

    def gettext(self, message: str) -> str:
        return self._mapping.get(message, message)


def detect_language() -> str:
    """Détecte la langue depuis ``TSCAN_LANG``, ``LC_ALL`` ou ``LANG``."""
    for var in ("TSCAN_LANG", "LC_ALL", "LANG"):
        val = (os.environ.get(var) or "").strip().lower()
        if val.startswith("en"):
            return "en"
        if val.startswith("pseudo"):
            return "pseudo"
        if val.startswith("fr"):
            return "fr"
    return DEFAULT_LANGUAGE


def set_language(lang: str | None) -> str:
    """Définit la langue active (repli sur ``fr`` si inconnue)."""
    global _CURRENT_LANGUAGE
    if not lang:
        _CURRENT_LANGUAGE = detect_language()
    else:
        norm = lang.strip().lower()[:6]
        if norm.startswith("en"):
            _CURRENT_LANGUAGE = "en"
        elif norm == "pseudo":
            _CURRENT_LANGUAGE = "pseudo"
        else:
            _CURRENT_LANGUAGE = DEFAULT_LANGUAGE
    return _CURRENT_LANGUAGE


def get_language() -> str:
    return _CURRENT_LANGUAGE


def get_translator(lang: str | None = None) -> gettext.NullTranslations:
    """Retourne un objet ``gettext.NullTranslations`` pour la langue demandée."""
    code = (lang or get_language()).lower()
    mapping = _CATALOGS.get(code, _CATALOGS[DEFAULT_LANGUAGE])
    return _DictTranslations(mapping)


def t(key: str, *, lang: str | None = None, **kwargs) -> str:
    """Traduit ``key`` avec repli ``fr`` puis ``key`` sans jamais lever d'erreur."""
    code = (lang or get_language()).lower()
    if code == "pseudo":
        base = _CATALOGS["en"].get(key) or _CATALOGS[DEFAULT_LANGUAGE].get(key) or key
        formatted = base.format(**kwargs) if kwargs else base
        return f"[!! {formatted} !!]"

    text = _CATALOGS.get(code, {}).get(key)
    if text is None:
        text = _CATALOGS[DEFAULT_LANGUAGE].get(key, key)
    if kwargs:
        try:
            return text.format(**kwargs)
        except (KeyError, ValueError):
            return text
    return text


def catalog_keys(lang: str) -> set[str]:
    """Retourne l'ensemble des clés présentes dans le catalogue ``lang``."""
    return set(_CATALOGS.get(lang, {}).keys())


@lru_cache(maxsize=4)
def _load_rule_i18n(lang: str) -> dict[str, dict[str, str]]:
    path = Path(data_root()) / "rules" / "i18n" / f"{lang}.yaml"
    if not path.exists():
        return {}
    try:
        raw = yaml.safe_load(path.read_text(encoding="utf-8"))
        if isinstance(raw, dict):
            return {
                str(k): {str(fk): str(fv) for fk, fv in v.items()}
                for k, v in raw.items()
                if isinstance(v, dict)
            }
    except (OSError, yaml.YAMLError):
        return {}
    return {}


def translate_rule(
    rule_id: str | None,
    field: str,
    default: str = "",
    *,
    lang: str | None = None,
) -> str:
    """Traduit un champ de règle (``name``, ``description``, ``recommendation``) sans toucher au YAML canonique."""
    if not rule_id:
        return default
    code = (lang or get_language()).lower()
    if code == "pseudo":
        base = _load_rule_i18n("en").get(rule_id, {}).get(field) or default
        return f"[!! {base} !!]" if base else ""
    val = _load_rule_i18n(code).get(rule_id, {}).get(field)
    if val is None and code != DEFAULT_LANGUAGE:
        val = _load_rule_i18n(DEFAULT_LANGUAGE).get(rule_id, {}).get(field)
    return val if val is not None else default


def format_date(value: datetime | date | str, *, lang: str | None = None) -> str:
    """Formate une date selon la langue active (FR: JJ/MM/AAAA, EN: YYYY-MM-DD)."""
    code = (lang or get_language()).lower()
    if isinstance(value, str):
        try:
            value = datetime.fromisoformat(value)
        except ValueError:
            return value
    if code == "en":
        return value.strftime("%Y-%m-%d")
    return value.strftime("%d/%m/%Y")


def format_number(value: float, *, decimals: int = 2, lang: str | None = None) -> str:
    """Formate un nombre selon la langue active (FR: virgule, EN: point)."""
    code = (lang or get_language()).lower()
    formatted = f"{value:.{decimals}f}"
    if code == "fr":
        return formatted.replace(".", ",")
    return formatted


class TscanQtTranslator(QTranslator):
    """Traducteur Qt léger branché sur le catalogue ``i18n``."""

    def __init__(self, lang: str | None = None, parent: QObject | None = None) -> None:
        super().__init__(parent)
        self.lang = (lang or get_language()).lower()

    def translate(self, context: str, source_text: str, disambiguation: str | None = None, n: int = -1) -> str:
        del context, disambiguation, n
        if source_text in _CATALOGS.get(self.lang, {}):
            return t(source_text, lang=self.lang)
        return source_text


def install_qt_translator(app, lang: str | None = None) -> TscanQtTranslator:
    """Installe un ``TscanQtTranslator`` sur une application Qt."""
    translator = TscanQtTranslator(lang=lang, parent=app)
    app.installTranslator(translator)
    return translator
