"""Filtrage contextuel par pile technologique détectée (anti-faux-positifs, I4/I6)."""

from __future__ import annotations

import json

from sqlalchemy.orm import Session

from tscan_core.models import Finding, FindingStatus, Scan
from tscan_core.status import AUTOMATIC_ACTOR, change_status

# Piles incompatibles : si l'une des technologies de `incompatible_with` est
# détectée ET qu'aucune des technologies `required_absent` n'est présente, un
# constat correspondant à `markers` est peu plausible -> PFP pour revue.
_TECH_CONTRADICTIONS: tuple[dict, ...] = (
    {
        "id": "php-on-dotnet",
        "markers": (".php", "wp-config.php", "wordpress", "phpmyadmin"),
        "incompatible_with": {"iis", "asp.net"},
        "required_absent": {"php", "wordpress"},
        "reason": "Constat PHP/WordPress sur une pile IIS/ASP.NET sans PHP détecté",
    },
    {
        "id": "dotnet-on-lamp",
        "markers": (".aspx", ".ashx", "web.config", "asp.net", "iis"),
        "incompatible_with": {"php", "apache", "nginx"},
        "required_absent": {"iis", "asp.net"},
        "reason": "Constat IIS/ASP.NET sur une pile Apache/Nginx/PHP sans ASP.NET détecté",
    },
    {
        "id": "php-on-java",
        "markers": (".php", "wp-config.php", "wordpress", "phpmyadmin"),
        "incompatible_with": {"tomcat", "java", "spring", "jetty"},
        "required_absent": {"php", "wordpress"},
        "reason": "Constat PHP/WordPress sur une pile Java/Tomcat/Spring sans PHP détecté",
    },
    {
        "id": "php-on-node",
        "markers": (".php", "wp-config.php", "wordpress", "phpmyadmin"),
        "incompatible_with": {"express", "node.js", "nodejs", "next.js"},
        "required_absent": {"php", "wordpress"},
        "reason": "Constat PHP/WordPress sur une pile Node.js/Express sans PHP détecté",
    },
    {
        "id": "php-on-python",
        "markers": (".php", "wp-config.php", "wordpress", "phpmyadmin"),
        "incompatible_with": {"python-werkzeug", "django", "flask", "gunicorn", "uvicorn"},
        "required_absent": {"php", "wordpress"},
        "reason": "Constat PHP/WordPress sur une pile Python (WSGI/Django/Flask) sans PHP détecté",
    },
    {
        "id": "java-on-php-or-dotnet",
        "markers": (".jsp", ".jspx", ".do", "web-inf", "struts", "spring-boot"),
        "incompatible_with": {"php", "iis", "asp.net"},
        "required_absent": {"tomcat", "java", "spring", "jetty"},
        "reason": "Constat Java/JSP/Spring sur une pile PHP ou IIS/ASP.NET sans Java détecté",
    },
    {
        "id": "dotnet-on-python-or-node",
        "markers": (".aspx", ".ashx", "web.config", "asp.net"),
        "incompatible_with": {"python-werkzeug", "django", "flask", "express", "node.js", "nodejs"},
        "required_absent": {"iis", "asp.net"},
        "reason": "Constat IIS/ASP.NET sur une pile Python ou Node.js sans ASP.NET détecté",
    },
)


def apply_technology_gating(
    session: Session,
    scan: Scan,
    technologies: list,
) -> int:
    """Signale en `POTENTIAL_FALSE_POSITIVE` les constats contredits par la pile détectée."""
    detected = {
        (getattr(t, "technology_name", None) or "").strip().lower()
        for t in (technologies or [])
        if getattr(t, "technology_name", None)
    }
    if not detected:
        return 0

    candidates = (
        session.query(Finding)
        .filter(Finding.scan_id == scan.id, Finding.status == FindingStatus.PROBABLE)
        .all()
    )
    flagged = 0
    for finding in candidates:
        haystack = " ".join(
            [
                (finding.title or "").lower(),
                (finding.matched_at or "").lower(),
                (finding.description or "").lower(),
            ]
        )
        for rule in _TECH_CONTRADICTIONS:
            if not any(m in haystack for m in rule["markers"]):
                continue
            if not (detected & rule["incompatible_with"]):
                continue
            if detected & rule["required_absent"]:
                continue

            reason = (
                f"Filtrage contextuel technologique ({rule['id']}) : {rule['reason']} "
                f"(technologies détectées : {', '.join(sorted(detected))})."
            )
            try:
                expl = json.loads(finding.score_explanation) if finding.score_explanation else []
                if not isinstance(expl, list):
                    expl = [str(expl)]
            except json.JSONDecodeError:
                expl = []
            expl.append(reason)
            finding.score_explanation = json.dumps(expl, ensure_ascii=False)
            finding.review_priority = "low"
            change_status(
                session,
                finding,
                FindingStatus.POTENTIAL_FALSE_POSITIVE,
                changed_by=AUTOMATIC_ACTOR,
                reason=reason,
            )
            flagged += 1
            break
    return flagged
