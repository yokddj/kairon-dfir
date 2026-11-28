from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Path, status
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.core.database import get_db, utc_now
from app.models.case import Case
from app.models.evidence import Evidence
from app.services.host_coverage import build_case_host_coverage
from app.services.host_identity import build_case_host_candidates, create_manual_case_host, delete_case_host, dismiss_host_candidate, get_case_host_deletion_preview, get_case_hosts, get_host_identity_audit, merge_hosts, rename_canonical_host, split_alias


router = APIRouter(prefix="/api/cases/{case_id}/hosts", tags=["hosts"])


class MergeHostsRequest(BaseModel):
    canonical_host_id: str
    aliases: list[str] = Field(default_factory=list)
    reason: str | None = None
    analyst: str | None = None


class AddAliasesRequest(BaseModel):
    aliases: list[str] = Field(default_factory=list)
    reason: str | None = None
    analyst: str | None = None


class RenameHostRequest(BaseModel):
    canonical_name: str | None = None
    display_name: str | None = None
    reason: str | None = None
    analyst: str | None = None


class CreateHostRequest(BaseModel):
    host_name: str
    reason: str | None = None
    analyst: str | None = None


class SplitAliasRequest(BaseModel):
    reason: str | None = None
    analyst: str | None = None


class DismissCandidateRequest(BaseModel):
    key: str
    reason: str | None = None
    analyst: str | None = None


class DeleteHostRequest(BaseModel):
    target_host_id: str | None = None
    reason: str | None = None
    analyst: str | None = None


def _ensure_case(db: Session, case_id: str) -> None:
    if not db.get(Case, case_id):
        raise HTTPException(status_code=404, detail="Case not found")


@router.get("")
def list_case_hosts(case_id: str, db: Session = Depends(get_db)) -> dict:
    _ensure_case(db, case_id)
    return {
        "case_id": case_id,
        "hosts": get_case_hosts(db, case_id),
        "host_candidates": build_case_host_candidates(db, case_id),
    }


@router.post("")
def create_case_host(case_id: str, payload: CreateHostRequest, db: Session = Depends(get_db)) -> dict:
    _ensure_case(db, case_id)
    try:
        host, created = create_manual_case_host(db, case_id, payload.host_name, analyst=payload.analyst, reason=payload.reason)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return {"case_id": case_id, "host": host, "created": created}


@router.post("/merge")
def merge_case_hosts(case_id: str, payload: MergeHostsRequest, db: Session = Depends(get_db)) -> dict:
    _ensure_case(db, case_id)
    try:
        host = merge_hosts(
            db,
            case_id,
            canonical_host_id=payload.canonical_host_id,
            aliases=payload.aliases,
            reason=payload.reason,
            analyst=payload.analyst,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return {"case_id": case_id, "host": host}


@router.post("/candidates/dismiss")
def dismiss_case_host_candidate(case_id: str, payload: DismissCandidateRequest, db: Session = Depends(get_db)) -> dict:
    """The analyst judged these hosts as different machines: stop suggesting it."""
    _ensure_case(db, case_id)
    try:
        dismiss_host_candidate(db, case_id, payload.key, reason=payload.reason, analyst=payload.analyst)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return {"case_id": case_id, "dismissed": payload.key}


@router.post("/{host_id}/aliases", status_code=status.HTTP_200_OK)
def add_host_aliases(case_id: str, host_id: str, payload: AddAliasesRequest, db: Session = Depends(get_db)) -> dict:
    _ensure_case(db, case_id)
    try:
        host = merge_hosts(
            db,
            case_id,
            canonical_host_id=host_id,
            aliases=payload.aliases,
            reason=payload.reason,
            analyst=payload.analyst,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return {"case_id": case_id, "host": host}


@router.delete("/{host_id}/aliases/{alias_id}")
def remove_host_alias(
    case_id: str,
    host_id: str = Path(...),
    alias_id: str = Path(...),
    reason: str | None = None,
    analyst: str | None = None,
    db: Session = Depends(get_db),
) -> dict:
    _ensure_case(db, case_id)
    try:
        host = split_alias(db, case_id, alias_id=alias_id, reason=reason, analyst=analyst)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return {"case_id": case_id, "detached_host": host, "source_host_id": host_id}


@router.patch("/{host_id}")
def update_case_host(case_id: str, host_id: str, payload: RenameHostRequest, db: Session = Depends(get_db)) -> dict:
    _ensure_case(db, case_id)
    target_name = payload.display_name or payload.canonical_name
    if not target_name:
        raise HTTPException(status_code=400, detail="display_name or canonical_name is required")
    try:
        host = rename_canonical_host(
            db,
            case_id,
            host_id=host_id,
            new_name=target_name,
            reason=payload.reason,
            analyst=payload.analyst,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return {"case_id": case_id, "host": host}


@router.get("/coverage")
def get_case_host_coverage(case_id: str, db: Session = Depends(get_db)) -> dict:
    """Which artefact families each host actually has, and which it lacks."""
    _ensure_case(db, case_id)
    return build_case_host_coverage(db, case_id)


@router.get("/{host_id}/deletion-preview")
def preview_case_host_deletion(case_id: str, host_id: str, db: Session = Depends(get_db)) -> dict:
    _ensure_case(db, case_id)
    try:
        preview = get_case_host_deletion_preview(db, case_id, host_id)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    return {"case_id": case_id, **preview}


@router.delete("/{host_id}")
def remove_case_host(case_id: str, host_id: str, payload: DeleteHostRequest = DeleteHostRequest(), db: Session = Depends(get_db)) -> dict:
    _ensure_case(db, case_id)
    try:
        result = delete_case_host(
            db,
            case_id,
            host_id,
            target_host_id=payload.target_host_id,
            reason=payload.reason,
            analyst=payload.analyst,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return result


@router.get("/audit")
def list_case_host_audit(case_id: str, db: Session = Depends(get_db)) -> dict:
    _ensure_case(db, case_id)
    return {"case_id": case_id, "items": get_host_identity_audit(db, case_id)}
