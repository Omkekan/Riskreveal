"""Read queries for findings, always scoped to the owning user.

Findings have no ``owner_id`` of their own: ownership comes from the scan that
produced them, so every query joins ``scans`` and filters on its owner. A
finding that belongs to someone else is indistinguishable from one that does
not exist.
"""

from __future__ import annotations

import uuid
from collections.abc import Sequence

from sqlalchemy import ColumnElement, func, select
from sqlalchemy.orm import Session

from riskreveal.domain.findings.models import Finding
from riskreveal.domain.scanning.models import Scan


def get_for_owner(db: Session, finding_id: uuid.UUID, owner_id: uuid.UUID) -> Finding | None:
    return db.scalar(
        select(Finding)
        .join(Scan, Scan.id == Finding.scan_id)
        .where(Finding.id == finding_id, Scan.owner_id == owner_id)
    )


def list_for_owner(
    db: Session,
    owner_id: uuid.UUID,
    *,
    scan_id: uuid.UUID | None,
    asset_id: uuid.UUID | None,
    severity: str | None,
    source: str | None = None,
    cve_id: str | None = None,
    distro_packaged: bool | None = None,
    extra_filters: Sequence[ColumnElement[bool]] = (),
    limit: int,
    offset: int,
) -> tuple[list[Finding], int]:
    """One page of the owner's findings.

    ``extra_filters`` are ready-made SQL conditions on :class:`Finding` columns. They let a
    caller that knows about another context (for example threat intelligence) narrow the
    results without this module importing that context.
    """
    base = select(Finding).join(Scan, Scan.id == Finding.scan_id).where(Scan.owner_id == owner_id)
    if scan_id is not None:
        base = base.where(Finding.scan_id == scan_id)
    if asset_id is not None:
        base = base.where(Finding.asset_id == asset_id)
    if severity is not None:
        base = base.where(Finding.severity == severity)
    if source is not None:
        base = base.where(Finding.source == source)
    if cve_id is not None:
        base = base.where(Finding.cve_id == cve_id)
    if distro_packaged is not None:
        packaged = Finding.distro.is_not(None)
        base = base.where(packaged if distro_packaged else ~packaged)
    for condition in extra_filters:
        base = base.where(condition)

    total = db.scalar(select(func.count()).select_from(base.subquery()))
    rows = db.scalars(
        base.order_by(Finding.created_at.desc(), Finding.id).limit(limit).offset(offset)
    ).all()
    return list(rows), total or 0
