"""QuotaNet FastAPI backend (loopback-only) and elevated launcher."""

from __future__ import annotations

import argparse
import ctypes
import logging
import os
import sys
import threading
from contextlib import asynccontextmanager
from logging.handlers import RotatingFileHandler
from pathlib import Path
from typing import Any, Literal

from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse
from pydantic import BaseModel, Field, field_validator

from .config import HOST, INDEX_PATH, LOG_PATH, PORT, ensure_dirs, is_admin
from .db import Database
from .engine import QuotaEngine

ROOT = Path(__file__).resolve().parent.parent


def _configure_logging() -> None:
    ensure_dirs()
    formatter = logging.Formatter("%(asctime)s [%(levelname)s] %(name)s: %(message)s")
    file_handler = RotatingFileHandler(LOG_PATH, maxBytes=2_000_000, backupCount=3, encoding="utf-8")
    file_handler.setFormatter(formatter)
    console = logging.StreamHandler()
    console.setFormatter(formatter)
    root = logging.getLogger()
    root.setLevel(logging.INFO)
    root.handlers.clear()
    root.addHandler(file_handler)
    root.addHandler(console)


def self_elevate(extra_args: list[str] | None = None) -> bool:
    """Request UAC elevation explicitly; returns True if launched."""
    args = [f'"{arg}"' for arg in [str(ROOT / "app" / "main.py"), *(extra_args or [])]]
    params = " ".join(args)
    try:
        rc = ctypes.windll.shell32.ShellExecuteW(
            None, "runas", sys.executable, params, str(ROOT), 1
        )
        return int(rc) > 32
    except Exception as exc:
        logging.getLogger("quotanet").error("Elevation failed: %s", exc)
        return False


_configure_logging()
logger = logging.getLogger("quotanet")

db = Database()
engine = QuotaEngine(db)


@asynccontextmanager
async def lifespan(_app: FastAPI):
    engine.start()
    logger.info("QuotaNet started on %s:%s (admin=%s)", HOST, PORT, is_admin())
    logger.info("Driver state: %s — %s", engine.driver_state, engine.driver_message)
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

    @field_validator("custom_name")
    @classmethod
    def strip_name(cls, v: str | None) -> str | None:
        return v.strip() if v is not None else None


def _device_view(device_id: int) -> dict[str, Any]:
    for dev in engine.get_devices_view():
        if int(dev["id"]) == device_id:
            return dev
    raise HTTPException(status_code=404, detail="Device not found")


@app.get("/", include_in_schema=False)
def index() -> FileResponse:
    return FileResponse(INDEX_PATH, media_type="text/html")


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
def events(limit: int = 100) -> list[dict[str, Any]]:
    return db.get_events(max(1, min(limit, 500)))


@app.post("/api/elevate")
def elevate() -> dict[str, Any]:
    if is_admin():
        return {"elevating": False, "message": "Already running as Administrator"}
    launched = self_elevate(["--request-elevation"])
    if launched:
        threading.Timer(2.0, lambda: os._exit(0)).start()
        return {"elevating": True, "message": "Approve the UAC prompt to restart QuotaNet with enforcement active."}
    return {"elevating": False, "message": "UAC elevation was declined or failed."}


@app.post("/api/restart-engine")
def restart_engine() -> dict[str, Any]:
    engine.stop()
    engine.start()
    return engine.get_status()


def main() -> None:
    parser = argparse.ArgumentParser(description="QuotaNet local server")
    parser.add_argument("--host", default=HOST)
    parser.add_argument("--port", type=int, default=PORT)
    parser.add_argument("--no-elevate", action="store_true", help="Run without requesting Administrator privileges")
    parser.add_argument("--request-elevation", action="store_true", help="Internal flag used by UAC relaunch")
    args = parser.parse_args()

    if args.request_elevation and not is_admin():
        print("Administrator privileges are required for WinDivert traffic control.")
        print("Requesting UAC elevation ...")
        if self_elevate(["--request-elevation"]):
            return
        print("UAC declined. Starting in monitoring-unavailable mode.")

    if not args.no_elevate and not args.request_elevation and not is_admin():
        print("QuotaNet requires Administrator privileges for real per-device traffic control.")
        print("Requesting UAC elevation (only the signed WinDivert driver is loaded on demand) ...")
        if self_elevate(["--request-elevation"]):
            return
        print("UAC declined. Starting with enforcement unavailable; use the dashboard to retry.")

    import uvicorn

    uvicorn.run(app, host=args.host, port=args.port, log_level="info")


if __name__ == "__main__":
    main()
