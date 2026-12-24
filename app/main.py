"""QuotaNet FastAPI backend (loopback-only).

Launching via ``python -m app.main`` delegates to ``app.launcher`` so UAC
elevation, console visibility, and single-instance handling are identical to
``start.bat``.
"""

from __future__ import annotations

import logging
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any, Literal

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import FileResponse
from pydantic import BaseModel, Field, field_validator

from .config import HOST, INDEX_PATH, LOCALES_DIR, PORT, is_admin
from .db import Database
from .engine import QuotaEngine
from .launcher import ElevationCancelled, elevate
from .logging_setup import configure_logging

ROOT = Path(__file__).resolve().parent.parent

configure_logging()
logger = logging.getLogger("quotanet")

db = Database()
engine = QuotaEngine(db)
_uvicorn_server: Any = None
_listen_address: str = f"{HOST}:{PORT}"


@asynccontextmanager
async def lifespan(_app: FastAPI):
    logger.info("Initializing WinDivert traffic engine")
    engine.start()
    logger.info("WinDivert initialization result: state=%s message=%s", engine.driver_state, engine.driver_message)
    if engine.driver_state == "active":
        print(f"[QuotaNet] WinDivert ACTIVE: {engine.driver_message}", flush=True)
    else:
        print(
            f"[QuotaNet] WinDivert initialization FAILED [{engine.driver_state}]: "
            f"{engine.driver_message}",
            flush=True,
        )
    logger.info("QuotaNet started on %s (admin=%s)", _listen_address, is_admin())
    try:
        yield
    finally:
        engine.stop()
        db.close()
        logger.info("QuotaNet stopped cleanly")


app = FastAPI(title="QuotaNet", version="0.1.0", lifespan=lifespan)


class DeviceUpdate(BaseModel):
    custom_name: str | None = Field(default=None, max_length=64)
    quota_bytes: int | None = Field(default=None, ge=0, le=10**13)
    normal_limit_kbps: int | None = Field(default=None, ge=0, le=10**7)
    reduced_kbps: int | None = Field(default=None, ge=1, le=10**7)
    post_quota_action: Literal["reduce", "block"] | None = None
    enforcement_enabled: bool | None = None
    restriction_paused: bool | None = None
    is_known: bool | None = None

    @field_validator("custom_name")
    @classmethod
    def strip_name(cls, v: str | None) -> str | None:
        return v.strip() if v is not None else None


class SettingsUpdate(BaseModel):
    default_quota_bytes: int | None = Field(default=None, ge=0, le=10**13)
    default_reduced_kbps: int | None = Field(default=None, ge=1, le=10**7)
    sample_retention_days: int | None = Field(default=None, ge=1, le=3650)


def _device_view(device_id: int) -> dict[str, Any]:
    for dev in engine.get_devices_view():
        if int(dev["id"]) == device_id:
            return dev
    raise HTTPException(status_code=404, detail="Device not found")


@app.get("/", include_in_schema=False)
def index() -> FileResponse:
    return FileResponse(INDEX_PATH, media_type="text/html")


@app.get("/locales/{lang}.json", include_in_schema=False)
def locale_file(lang: str) -> FileResponse:
    if lang not in ("ar", "en"):
        raise HTTPException(status_code=404, detail="Unknown language")
    path = LOCALES_DIR / f"{lang}.json"
    if not path.is_file():
        raise HTTPException(status_code=404, detail="Locale file not found")
    return FileResponse(path, media_type="application/json")


@app.get("/api/status")
def status() -> dict[str, Any]:
    devices = engine.get_devices_view()
    total_bytes = sum(int(d["total_bytes"]) for d in devices)
    exceeded = sum(
        1
        for d in devices
        if int(d["quota_bytes"]) > 0 and int(d["total_bytes"]) >= int(d["quota_bytes"])
    )
    return {
        **engine.get_status(),
        "is_admin": is_admin(),
        "devices_total": len(devices),
        "devices_online": sum(1 for d in devices if d["online"]),
        "devices_exceeded": exceeded,
        "total_daily_bytes": total_bytes,
    }


@app.get("/api/devices")
def get_devices() -> list[dict[str, Any]]:
    return engine.get_devices_view()


@app.patch("/api/devices/{device_id}")
def update_device(device_id: int, payload: DeviceUpdate) -> dict[str, Any]:
    changes = payload.model_dump(exclude_unset=True)
    try:
        db.update_device(device_id, **changes)
    except KeyError as exc:
        raise HTTPException(status_code=404, detail="Device not found") from exc
    engine.refresh_rules()
    return _device_view(device_id)


@app.post("/api/devices/{device_id}/reset")
def reset_device(device_id: int) -> dict[str, Any]:
    try:
        db.reset_device_usage(device_id)
    except KeyError as exc:
        raise HTTPException(status_code=404, detail="Device not found") from exc
    engine.refresh_rules()
    return _device_view(device_id)


@app.get("/api/devices/{device_id}/history")
def device_history(device_id: int, limit: int = 30) -> list[dict[str, Any]]:
    try:
        db.get_device(device_id)
    except KeyError as exc:
        raise HTTPException(status_code=404, detail="Device not found") from exc
    return db.get_history(device_id, max(1, min(limit, 365)))


@app.get("/api/events")
def events(
    limit: int = 100,
    device_id: int | None = None,
    event_type: str | None = None,
    since: str | None = None,
    until: str | None = None,
) -> list[dict[str, Any]]:
    return db.get_events(
        max(1, min(limit, 500)),
        device_id=device_id,
        event_type=event_type,
        since=since,
        until=until,
    )


@app.get("/api/settings")
def get_settings() -> dict[str, Any]:
    values = db.get_settings()
    return {
        "default_quota_bytes": int(values.get("default_quota_bytes") or 0),
        "default_reduced_kbps": int(values.get("default_reduced_kbps") or 0),
        "sample_retention_days": int(values.get("sample_retention_days") or 90),
    }


@app.put("/api/settings")
def update_settings(payload: SettingsUpdate) -> dict[str, Any]:
    changes = {
        key: str(value)
        for key, value in payload.model_dump(exclude_unset=True).items()
        if value is not None
    }
    if changes:
        db.set_settings(changes)
    return get_settings()


@app.post("/api/elevate")
def api_elevate() -> dict[str, Any]:
    if is_admin():
        return {"elevating": False, "message": "Already running as Administrator"}
    try:
        elevate(["--host", HOST, "--port", str(PORT)], wait=False)
    except ElevationCancelled:
        return {"elevating": False, "message": "UAC elevation was cancelled by the user."}
    except Exception as exc:
        logger.exception("UAC elevation request failed")
        return {"elevating": False, "message": f"UAC elevation failed: {exc}"}
    logger.info("UAC elevation requested from dashboard; elevated launcher will replace this instance")
    return {
        "elevating": True,
        "message": "Approve the UAC prompt. The elevated server will take over automatically.",
    }


@app.post("/api/shutdown", include_in_schema=False)
def api_shutdown(request: Request) -> dict[str, Any]:
    """Allow the elevated replacement instance to stop a non-elevated server."""
    client = request.client.host if request.client else ""
    if client not in ("127.0.0.1", "::1", "localhost"):
        raise HTTPException(status_code=403, detail="Local requests only")
    if _uvicorn_server is None:
        raise HTTPException(status_code=503, detail="No managed server instance")
    logger.info("Shutdown requested from loopback client %s", client)
    _uvicorn_server.should_exit = True
    return {"shutting_down": True}


@app.post("/api/restart-engine")
def restart_engine() -> dict[str, Any]:
    engine.stop()
    engine.start()
    return engine.get_status()


def main() -> None:
    from .launcher import main as launcher_main

    raise SystemExit(launcher_main())


if __name__ == "__main__":
    main()
