"""Points de reprise et reprise après interruption pour les scans longs (LOT-26)."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import UTC, datetime

from sqlalchemy.orm import Session

from tscan_core.models import Scan


@dataclass
class CheckpointState:
    """État de reprise sérialisé dans ``Scan.recon_json['checkpoint']``."""

    completed_stages: list[str] = field(default_factory=list)
    crawled_urls: list[str] = field(default_factory=list)
    interrupted: bool = False


def load_checkpoint(observations: dict) -> CheckpointState:
    """Extrait l'état de reprise depuis ``observations``."""
    raw = observations.get("checkpoint")
    if not isinstance(raw, dict):
        return CheckpointState()
    stages = [str(s) for s in raw.get("completed_stages", []) if isinstance(s, str)]
    urls = [str(u) for u in raw.get("crawled_urls", []) if isinstance(u, str)]
    return CheckpointState(
        completed_stages=stages,
        crawled_urls=urls,
        interrupted=bool(raw.get("interrupted", False)),
    )


def save_checkpoint(
    session: Session,
    scan: Scan,
    observations: dict,
    stage: str | None = None,
    *,
    crawled_urls: list[str] | None = None,
    interrupted: bool | None = None,
) -> CheckpointState:
    """Met à jour et persiste le point de contrôle du scan en base."""
    state = load_checkpoint(observations)
    if stage and stage not in state.completed_stages:
        state.completed_stages.append(stage)
    if crawled_urls is not None:
        state.crawled_urls = list(dict.fromkeys(crawled_urls))
    if interrupted is not None:
        state.interrupted = interrupted

    observations["checkpoint"] = {
        "completed_stages": list(state.completed_stages),
        "crawled_urls": list(state.crawled_urls),
        "interrupted": state.interrupted,
        "updated_at": datetime.now(UTC).isoformat(),
    }
    scan.recon_json = json.dumps(observations, ensure_ascii=False)
    session.add(scan)
    session.commit()
    return state
