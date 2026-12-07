from __future__ import annotations

from fastapi import Depends, HTTPException, Request
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.models.user import User
from app.models.service_token import ServiceToken
from app.models.session import Session as UserSession
from app.services.auth_utils import hash_token
from datetime import datetime, timezone


class ServiceTokenPrincipal:
    """Stands in for a human ``User`` when a request authenticated with a
    service token instead of a session cookie. Deliberately minimal and not
    a ``User`` subclass: code that branches on ``isinstance(x, User)`` must
    not accidentally treat this as one and grant it a human's privileges.

    ``is_admin`` is always ``False`` -- a service token is never allowed
    into anything admin-only (user management, other service tokens,
    case access grants), regardless of its scope.
    """

    is_admin = False
    is_active = True

    def __init__(self, token: ServiceToken):
        self.token = token
        self.id = f"service-token:{token.id}"
        self.scope = token.scope


def _get_session_user_dep(request: Request, db: Session) -> User | None:
    token = request.cookies.get("kairon_session")
    if not token:
        return None
    token_h = hash_token(token)
    session = db.query(UserSession).filter(
        UserSession.token_hash == token_h,
        UserSession.revoked_at == None,
    ).first()
    if not session:
        return None
    if session.expires_at < datetime.now(timezone.utc).isoformat():
        session.revoked_at = datetime.now(timezone.utc).isoformat()
        db.commit()
        return None
    user = db.get(User, session.user_id)
    if not user or not user.is_active:
        return None
    return user


def get_current_user(request: Request, db: Session = Depends(get_db)) -> User:
    user = _get_session_user_dep(request, db)
    if not user:
        raise HTTPException(status_code=401, detail="Not authenticated")
    return user


def require_admin(user: User = Depends(get_current_user)) -> User:
    if not user.is_admin:
        raise HTTPException(status_code=403, detail="Admin required")
    return user


def require_case_access(case_id: str):
    """Any signed-in user may work on any case; see get_effective_case_role."""
    def _check(request: Request, db: Session = Depends(get_db)) -> User:
        user = get_current_user(request, db)
        if get_effective_case_role(user, case_id, db) is None:
            raise HTTPException(status_code=403, detail="Access denied to this case")
        return user
    return _check


def get_optional_user(request: Request, db: Session = Depends(get_db)) -> User | None:
    return _get_session_user_dep(request, db)


def get_effective_case_role(user: User | ServiceTokenPrincipal, case_id: str, db: Session) -> str | None:
    if isinstance(user, ServiceTokenPrincipal):
        # By design a service token's scope is every case: granting access
        # case by case, the way a human user gets it, would make an
        # automated integration re-grant access every time a new case is
        # opened. See app.services.service_tokens for the rationale.
        return user.scope
    if user.is_admin:
        return "admin"
    # Every signed-in user works on every case: Kairon is run by one trusted team per
    # deployment, and per-case access control is not enabled (docs/roadmap.md). Requiring a
    # CaseAccess row here locked Standard users out of every case, the ones they created
    # included, since nothing grants that row outside the setup wizard and there is no UI for
    # it. The case_access table and the admin grant/revoke API are kept, without effect, as
    # the base for real per-case access control if a deployment ever needs it.
    if not getattr(user, "is_active", False):
        return None
    return "user"
