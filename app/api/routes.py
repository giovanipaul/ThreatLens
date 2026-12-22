import os
import time
from datetime import timedelta
from pathlib import Path
from typing import Annotated

import httpx
from fastapi import (
    APIRouter,
    BackgroundTasks,
    Depends,
    File,
    HTTPException,
    Query,
    Request,
    UploadFile,
    status,
)
from fastapi.responses import Response
from pydantic import IPvAnyAddress
from sqlalchemy.exc import IntegrityError

from app.api.dependencies import (
    get_current_user,
    get_detection_settings,
    get_repository,
    require_admin,
    require_csrf,
)
from app.auth import AuthenticatedUser, UserRole
from app.config import DetectionSettings
from app.detection import (
    BruteForceDetector,
    CredentialStuffingDetector,
    PasswordSprayDetector,
    SuspiciousSuccessDetector,
)
from app.models.security_alert import (
    AlertSeverity,
    AlertStatus,
    ManagedAlert,
)
from app.models.security_event import AuthenticationResult, SecurityEvent
from app.parsers import AuthLogParser, LinuxAuthLogParser
from app.parsers.auth_log import AuthLogFormatError, AuthLogRowLimitError
from app.schemas import (
    AlertHistoryResponse,
    AlertStatusResponse,
    AlertStatusUpdate,
    AuditResponse,
    ImportSummary,
    PasswordChange,
    UserCreate,
    UserResponse,
    UserUpdate,
)
from app.schemas.explanations import AlertExplanation
from app.services import alerts_to_csv, events_to_csv, models_to_json
from app.services.alert_evidence import alert_evidence
from app.services.explanation_provider import (
    ExplanationProviderError,
    generate_guidance,
)
from app.services.webhook import dispatch_alert_webhook
from app.storage import ThreatRepository
from app.storage.explanations import (
    cache_guidance,
    cached_guidance,
    evidence_cache_key,
    reserve_provider_call,
)

router = APIRouter(prefix="/api")

RepositoryDependency = Annotated[ThreatRepository, Depends(get_repository)]
SettingsDependency = Annotated[
    DetectionSettings,
    Depends(get_detection_settings),
]
UserDependency = Annotated[AuthenticatedUser, Depends(get_current_user)]
AdminDependency = Annotated[AuthenticatedUser, Depends(require_admin)]
CsrfDependency = Annotated[None, Depends(require_csrf)]
MAX_UPLOAD_BYTES = 2 * 1024 * 1024
MAX_LOG_LINES = 50_000
ALLOWED_LOG_EXTENSIONS = {".log", ".txt", ".csv", ".json"}
EXPLANATION_MODEL = "gpt-4o-mini"


@router.post(
    "/logs/import",
    response_model=ImportSummary,
    status_code=status.HTTP_201_CREATED,
)
async def import_log(
    request: Request,
    background_tasks: BackgroundTasks,
    repository: RepositoryDependency,
    settings: SettingsDependency,
    admin: AdminDependency,
    csrf: CsrfDependency,
    file: Annotated[UploadFile, File(description="UTF-8 Linux authentication log, CSV, or JSON")],
    year: Annotated[int | None, Query(ge=1970, le=9999)] = None,
) -> ImportSummary:
    started_at = time.perf_counter()
    extension = Path(file.filename or "").suffix.lower()
    if extension not in ALLOWED_LOG_EXTENSIONS:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Log file must use a .log, .txt, .csv, or .json extension.",
        )

    contents = await file.read(settings.max_upload_bytes + 1)
    if len(contents) > settings.max_upload_bytes:
        raise HTTPException(
            status_code=status.HTTP_413_CONTENT_TOO_LARGE,
            detail=f"Log file must not exceed {settings.max_upload_mb} MB.",
        )

    try:
        text = contents.decode("utf-8-sig")
    except UnicodeDecodeError as error:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Log file must use UTF-8 encoding.",
        ) from error

    rows_rejected = 0
    row_errors = []
    if extension in {".csv", ".json"}:
        parser = AuthLogParser(max_rows=settings.max_log_lines)
        try:
            parsed = parser.parse_csv(text) if extension == ".csv" else parser.parse_json(text)
        except AuthLogFormatError as error:
            raise HTTPException(status_code=400, detail=str(error)) from error
        except AuthLogRowLimitError as error:
            raise HTTPException(
                status_code=413,
                detail=f"Log file must not exceed {settings.max_log_lines:,} rows.",
            ) from error
        events = parsed.events
        lines_received = parsed.rows_received
        rows_rejected = parsed.rows_rejected
        row_errors = parsed.row_errors
    else:
        lines = text.splitlines()
        if len(lines) > settings.max_log_lines:
            raise HTTPException(
                status_code=status.HTTP_413_CONTENT_TOO_LARGE,
                detail=f"Log file must not exceed {settings.max_log_lines:,} lines.",
            )
        events = LinuxAuthLogParser(year=year).parse_lines(lines)
        lines_received = len(lines)
    alerts = [
        *BruteForceDetector(
            failure_threshold=settings.brute_force_threshold,
            window=timedelta(seconds=settings.brute_force_window_seconds),
        ).detect(events),
        *PasswordSprayDetector(
            username_threshold=settings.password_spray_user_threshold,
            window=timedelta(seconds=settings.password_spray_window_seconds),
        ).detect(events),
        *SuspiciousSuccessDetector(
            failure_threshold=settings.suspicious_success_failure_threshold,
            window=timedelta(
                seconds=settings.suspicious_success_window_seconds
            ),
        ).detect(events),
        *CredentialStuffingDetector(
            ip_threshold=settings.credential_stuffing_ip_threshold,
            window=timedelta(
                seconds=settings.credential_stuffing_window_seconds
            ),
        ).detect(events),
    ]

    events_saved = repository.save_events(events)
    new_alerts = repository.save_new_alerts(alerts)
    summary = ImportSummary(
        filename=file.filename or "uploaded.log",
        lines_received=lines_received,
        rows_rejected=rows_rejected,
        row_errors=row_errors,
        events_parsed=len(events),
        events_saved=events_saved,
        alerts_generated=len(alerts),
        alerts_saved=len(new_alerts),
    )
    if settings.webhook_url:
        for alert in new_alerts:
            if alert.severity != AlertSeverity.HIGH:
                continue
            background_tasks.add_task(
                _deliver_webhook, settings.webhook_url, alert,
                settings.webhook_timeout_seconds, request.app.state.logger,
                request.state.request_id,
            )
    repository.record_audit(
        "log.imported",
        actor_id=admin.id,
        target_type="log",
        target_id=file.filename,
        details={"events_saved": summary.events_saved},
    )
    duration = time.perf_counter() - started_at
    request.app.state.observability.record_import(
        events_parsed=summary.events_parsed,
        events_saved=summary.events_saved,
        alerts_generated=summary.alerts_generated,
        alerts_saved=summary.alerts_saved,
        duration_seconds=duration,
    )
    request.app.state.logger.info(
        "log.imported",
        extra={
            "request_id": request.state.request_id,
            "log_filename": summary.filename,
            "events_parsed": summary.events_parsed,
            "events_saved": summary.events_saved,
            "alerts_generated": summary.alerts_generated,
            "alerts_saved": summary.alerts_saved,
            "duration_ms": round(duration * 1000, 3),
        },
    )
    return summary


def _deliver_webhook(url, alert, timeout_seconds, logger, request_id):
    if not dispatch_alert_webhook(url, alert, timeout_seconds=timeout_seconds):
        logger.warning(
            "webhook.delivery_failed",
            extra={"request_id": request_id, "alert_type": alert.alert_type.value},
        )


@router.get("/events", response_model=list[SecurityEvent])
def list_events(
    repository: RepositoryDependency,
    user: UserDependency,
    result: AuthenticationResult | None = None,
    source_ip: IPvAnyAddress | None = None,
    limit: Annotated[int, Query(ge=1, le=1000)] = 100,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> list[SecurityEvent]:
    return repository.list_events(
        result=result,
        source_ip=str(source_ip) if source_ip is not None else None,
        limit=limit,
        offset=offset,
    )


@router.get("/alerts", response_model=list[ManagedAlert])
def list_alerts(
    repository: RepositoryDependency,
    user: UserDependency,
    severity: AlertSeverity | None = None,
    status_filter: Annotated[AlertStatus | None, Query(alias="status")] = None,
    limit: Annotated[int, Query(ge=1, le=1000)] = 100,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> list[ManagedAlert]:
    return repository.list_managed_alerts(
        severity=severity,
        status=status_filter,
        limit=limit,
        offset=offset,
    )


@router.post("/alerts/{alert_id}/explanation", response_model=AlertExplanation)
def explain_alert(
    alert_id: int,
    repository: RepositoryDependency,
    user: UserDependency,
    csrf: CsrfDependency,
) -> AlertExplanation:
    api_key = os.getenv("THREATLENS_OPENAI_API_KEY", "").strip()
    if not api_key:
        raise HTTPException(status_code=503, detail="Alert explanations are not configured.")
    alert = repository.get_alert(alert_id)
    if alert is None:
        raise HTTPException(status_code=404, detail="Alert not found.")
    evidence = alert_evidence(alert)
    cache_key = evidence_cache_key(evidence, EXPLANATION_MODEL)
    guidance = cached_guidance(repository, cache_key)
    was_cached = guidance is not None
    if guidance is None:
        if not reserve_provider_call(repository, user.id):
            raise HTTPException(status_code=429, detail="Explanation request limit reached.")
        repository.record_audit("explanation.requested", actor_id=user.id, target_type="alert", target_id=str(alert_id))
        try:
            with httpx.Client() as client:
                guidance = generate_guidance(evidence, api_key=api_key, model=EXPLANATION_MODEL, client=client)
        except ExplanationProviderError as error:
            repository.record_audit("explanation.failed", actor_id=user.id, target_type="alert", target_id=str(alert_id))
            raise HTTPException(status_code=502, detail="Alert explanation is temporarily unavailable.") from error
        cache_guidance(repository, cache_key, guidance)
    repository.record_audit("explanation.viewed", actor_id=user.id, target_type="alert", target_id=str(alert_id), details={"cached": was_cached})
    return AlertExplanation(**guidance.model_dump(), evidence=evidence, cached=was_cached)


@router.patch(
    "/alerts/{alert_id}/status",
    response_model=AlertStatusResponse,
)
def update_alert_status(
    alert_id: int,
    update: AlertStatusUpdate,
    repository: RepositoryDependency,
    user: UserDependency,
    csrf: CsrfDependency,
) -> AlertStatusResponse:
    if not repository.set_alert_status(
        alert_id,
        update.status,
        actor=user,
        note=update.note,
    ):
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Alert not found.",
        )
    repository.record_audit(
        "alert.status_changed",
        actor_id=user.id,
        target_type="alert",
        target_id=str(alert_id),
        details={"status": update.status.value, "note_provided": bool(update.note)},
    )
    return AlertStatusResponse(id=alert_id, status=update.status)


@router.get(
    "/alerts/{alert_id}/history",
    response_model=list[AlertHistoryResponse],
)
def list_alert_history(
    alert_id: int,
    repository: RepositoryDependency,
    user: UserDependency,
) -> list[AlertHistoryResponse]:
    history = repository.list_alert_history(alert_id)
    if history is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Alert not found.",
        )
    return [AlertHistoryResponse(**vars(entry)) for entry in history]


@router.post("/account/password", status_code=status.HTTP_204_NO_CONTENT)
def change_password(
    update: PasswordChange,
    repository: RepositoryDependency,
    user: UserDependency,
    csrf: CsrfDependency,
) -> Response:
    if not repository.change_password(
        user.id,
        update.current_password,
        update.new_password,
    ):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Current password is incorrect.",
        )
    repository.record_audit(
        "account.password_changed",
        actor_id=user.id,
        target_type="user",
        target_id=str(user.id),
    )
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.get("/admin/users", response_model=list[UserResponse])
def list_users(
    repository: RepositoryDependency,
    admin: AdminDependency,
) -> list[UserResponse]:
    return [UserResponse(**vars(user)) for user in repository.list_users()]


@router.post(
    "/admin/users",
    response_model=UserResponse,
    status_code=status.HTTP_201_CREATED,
)
def create_user(
    create: UserCreate,
    repository: RepositoryDependency,
    admin: AdminDependency,
    csrf: CsrfDependency,
) -> UserResponse:
    try:
        user = repository.create_user(create.username, create.password, create.role)
    except (IntegrityError, ValueError) as error:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Username already exists or is invalid.",
        ) from error
    repository.record_audit(
        "user.created",
        actor_id=admin.id,
        target_type="user",
        target_id=str(user.id),
        details={"role": user.role.value},
    )
    account = next(item for item in repository.list_users() if item.id == user.id)
    return UserResponse(**vars(account))


@router.patch("/admin/users/{user_id}", response_model=UserResponse)
def update_user(
    user_id: int,
    update: UserUpdate,
    repository: RepositoryDependency,
    admin: AdminDependency,
    csrf: CsrfDependency,
) -> UserResponse:
    if user_id == admin.id and (
        update.active is False or update.role == UserRole.ANALYST
    ):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Administrators cannot remove their own access.",
        )
    account = repository.update_user(
        user_id,
        role=update.role,
        active=update.active,
    )
    if account is None:
        raise HTTPException(status_code=404, detail="User not found.")
    repository.record_audit(
        "user.updated",
        actor_id=admin.id,
        target_type="user",
        target_id=str(user_id),
        details=update.model_dump(exclude_none=True, mode="json"),
    )
    return UserResponse(**vars(account))


@router.post(
    "/admin/users/{user_id}/revoke-sessions",
    status_code=status.HTTP_204_NO_CONTENT,
)
def revoke_sessions(
    user_id: int,
    repository: RepositoryDependency,
    admin: AdminDependency,
    csrf: CsrfDependency,
) -> Response:
    if not repository.revoke_user_sessions(user_id):
        raise HTTPException(status_code=404, detail="User not found.")
    repository.record_audit(
        "user.sessions_revoked",
        actor_id=admin.id,
        target_type="user",
        target_id=str(user_id),
    )
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.get("/admin/audit", response_model=list[AuditResponse])
def list_audit(
    repository: RepositoryDependency,
    admin: AdminDependency,
    limit: Annotated[int, Query(ge=1, le=1000)] = 100,
) -> list[AuditResponse]:
    return [
        AuditResponse(**vars(entry))
        for entry in repository.list_audit_entries(limit)
    ]


@router.get("/reports/events.csv")
def export_events_csv(
    repository: RepositoryDependency,
    user: UserDependency,
    result: AuthenticationResult | None = None,
    source_ip: IPvAnyAddress | None = None,
) -> Response:
    events = repository.list_events(
        result=result,
        source_ip=str(source_ip) if source_ip is not None else None,
        limit=1000,
    )
    return _download_response(
        events_to_csv(events),
        filename="threatlens-events.csv",
        media_type="text/csv",
    )


@router.get("/reports/events.json")
def export_events_json(
    repository: RepositoryDependency,
    user: UserDependency,
    result: AuthenticationResult | None = None,
    source_ip: IPvAnyAddress | None = None,
) -> Response:
    events = repository.list_events(
        result=result,
        source_ip=str(source_ip) if source_ip is not None else None,
        limit=1000,
    )
    return _download_response(
        models_to_json(events),
        filename="threatlens-events.json",
        media_type="application/json",
    )


@router.get("/reports/alerts.csv")
def export_alerts_csv(
    repository: RepositoryDependency,
    user: UserDependency,
    severity: AlertSeverity | None = None,
) -> Response:
    alerts = repository.list_alerts(severity=severity, limit=1000)
    return _download_response(
        alerts_to_csv(alerts),
        filename="threatlens-alerts.csv",
        media_type="text/csv",
    )


@router.get("/reports/alerts.json")
def export_alerts_json(
    repository: RepositoryDependency,
    user: UserDependency,
    severity: AlertSeverity | None = None,
) -> Response:
    alerts = repository.list_alerts(severity=severity, limit=1000)
    return _download_response(
        models_to_json(alerts),
        filename="threatlens-alerts.json",
        media_type="application/json",
    )


def _download_response(
    content: str,
    *,
    filename: str,
    media_type: str,
) -> Response:
    return Response(
        content=content,
        media_type=media_type,
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )
