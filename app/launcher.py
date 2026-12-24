"""QuotaNet Windows startup launcher.

Responsibilities:
  * Log launcher lifecycle with timestamps (cwd, Python executable, privileges).
  * Request UAC elevation once, preserving all arguments and project directory.
  * Keep the console visible on UAC cancellation or any startup/WinDivert error.
  * Prevent duplicate server/launcher instances.
  * Run the FastAPI server in the foreground so its console remains open.

Usage:
    .venv\\Scripts\\python.exe -m app.launcher [args]
"""

from __future__ import annotations

import argparse
import ctypes
import json
import logging
import os
import subprocess
import sys
import time
import traceback
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

from .config import BASE_DIR, HOST, PORT, ensure_dirs, is_admin
from .logging_setup import configure_logging

logger = logging.getLogger("quotanet.launcher")

CREATE_NO_WINDOW = 0x08000000
ERROR_ALREADY_EXISTS = 183
SERVER_MUTEX = "Local\\QuotaNet_Server_SingleInstance"


class ElevationCancelled(Exception):
    """Raised when the user denies the UAC prompt."""


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="QuotaNet local server launcher")
    parser.add_argument("--host", default=HOST)
    parser.add_argument("--port", type=int, default=PORT)
    parser.add_argument("--no-elevate", action="store_true", help="Do not request Administrator privileges")
    parser.add_argument("--elevated-child", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("--no-pause", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("--request-elevation", action="store_true", help=argparse.SUPPRESS)
    return parser.parse_args(argv)


def log_environment(stage: str, args: argparse.Namespace) -> None:
    logger.info(
        "%s | pid=%s cwd=%s python=%s prefix=%s admin=%s args=%s",
        stage,
        os.getpid(),
        Path.cwd(),
        sys.executable,
        sys.prefix,
        is_admin(),
        sys.argv[1:],
    )


def _acquire_mutex(name: str) -> int | None:
    """Atomically acquire a session-local Windows named mutex; None if already held."""
    if sys.platform != "win32":
        return 0
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    create_mutex = kernel32.CreateMutexW
    create_mutex.restype = ctypes.c_void_p
    create_mutex.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_wchar_p]
    handle = create_mutex(None, True, name)
    if not handle:
        logger.error("CreateMutexW failed: %s", ctypes.get_last_error())
        return None
    if ctypes.get_last_error() == ERROR_ALREADY_EXISTS:
        kernel32.CloseHandle(ctypes.c_void_p(handle))
        return None
    return int(handle)


def _release_mutex(handle: int | None) -> None:
    if handle is None or sys.platform != "win32":
        return
    kernel32 = ctypes.windll.kernel32
    kernel32.ReleaseMutex(ctypes.c_void_p(handle))
    kernel32.CloseHandle(ctypes.c_void_p(handle))


def _ps_literal(text: str) -> str:
    """Single-quoted PowerShell string literal."""
    return "'" + text.replace("'", "''") + "'"


def get_server_status(port: int) -> dict[str, Any] | None:
    try:
        with urllib.request.urlopen(f"http://{HOST}:{port}/api/status", timeout=1.5) as resp:
            if resp.status != 200:
                return None
            data = json.loads(resp.read().decode("utf-8"))
            return data if isinstance(data, dict) and "monitoring_active" in data else None
    except (urllib.error.URLError, OSError, ValueError, TimeoutError):
        return None


def request_server_shutdown(port: int) -> bool:
    try:
        req = urllib.request.Request(f"http://{HOST}:{port}/api/shutdown", data=b"{}", method="POST")
        req.add_header("Content-Type", "application/json")
        with urllib.request.urlopen(req, timeout=3) as resp:
            return resp.status == 200
    except (urllib.error.URLError, OSError, TimeoutError):
        return False


def wait_for_port_free(port: int, timeout: float = 15.0) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if get_server_status(port) is None:
            return True
        time.sleep(0.3)
    return get_server_status(port) is None


def elevate(args: list[str], wait: bool = True) -> tuple[int | None, str]:
    """Launch an elevated copy of this launcher with identical arguments.

    Returns (exit_code, error_text). Raises ElevationCancelled on UAC denial.
    With wait=True the parent console stays open and shows errors/cancellation.
    With wait=False (used by /api/elevate) the call returns immediately; the
    elevated child replaces the existing non-elevated server itself.
    """
    # Windows drops -WorkingDirectory / lpDirectory on -Verb RunAs elevation, so
    # the elevated interpreter may start in C:\Windows\System32. Launch an
    # absolute-path entry script that sets sys.path and cwd itself; this also
    # avoids PowerShell -ArgumentList mangling of -c string quoting.
    child_args = ["--elevated-child", *(a for a in args if a != "--no-pause")]
    venv_python = BASE_DIR / ".venv" / "Scripts" / "python.exe"
    python_exe = str(venv_python) if venv_python.exists() else sys.executable
    cmd = [python_exe, str(BASE_DIR / "app" / "elevated_entry.py"), *child_args]
    # Start-Process prepends -FilePath automatically; -ArgumentList must NOT
    # repeat the executable path (otherwise Python executes python.exe as a script).
    arg_line = subprocess.list2cmdline(cmd[1:])
    wait_flag = " -PassThru -Wait" if wait else ""
    script = (
        "$ErrorActionPreference = 'Stop'\n"
        "try {\n"
        f"  $p = Start-Process -FilePath {_ps_literal(python_exe)} "
        f"-ArgumentList {_ps_literal(arg_line)} "
        f"-WorkingDirectory {_ps_literal(str(BASE_DIR))} "
        f"-Verb RunAs{wait_flag} -ErrorAction Stop\n"
        + ("  exit $p.ExitCode\n" if wait else "  exit 0\n")
        + "} catch {\n"
        "  [Console]::Error.WriteLine($_.Exception.Message)\n"
        "  if ($_.Exception.Message -match 'cancel') { exit 1223 }\n"
        "  exit 1\n"
        "}\n"
    )
    proc = subprocess.run(
        ["powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", script],
        capture_output=True,
        text=True,
        timeout=None,
        creationflags=0 if wait else CREATE_NO_WINDOW,
    )
    error_text = (proc.stderr or "").strip()
    if proc.returncode == 1223 or "cancel" in error_text.lower():
        raise ElevationCancelled(error_text or "UAC prompt was cancelled by the user")
    return proc.returncode, error_text


def pause_console(args: argparse.Namespace, message: str) -> None:
    """Keep a double-clicked console open long enough to read the message."""
    print(message, flush=True)
    if not args.no_pause and sys.stdin is not None and sys.stdin.isatty():
        try:
            input("Press Enter to close this window...")
        except (EOFError, KeyboardInterrupt):
            pass


def _prepare_existing_instance(port: int, elevated: bool) -> bool:
    """Return True if startup may proceed; False if a duplicate is already running."""
    existing = get_server_status(port)
    if existing is None:
        return True
    if existing.get("is_admin"):
        print(
            f"[QuotaNet] QuotaNet is ALREADY RUNNING (elevated, enforcement active) "
            f"at http://{HOST}:{port}",
            flush=True,
        )
        logger.warning("Duplicate startup refused: elevated server already running on port %s", port)
        return False

    # A non-elevated instance exists: an elevated launch is meant to replace it.
    if elevated:
        print(
            f"[QuotaNet] Replacing non-elevated instance on port {port} with elevated server...",
            flush=True,
        )
        logger.info("Stopping existing non-elevated server so elevated server can bind port %s", port)
        request_server_shutdown(port)
        if not wait_for_port_free(port, timeout=15.0):
            print(
                f"[QuotaNet] ERROR: Old instance on port {port} did not exit; refusing duplicate startup.",
                flush=True,
            )
            logger.error("Existing non-elevated server did not exit within 15s")
            return False
        return True

    print(
        f"[QuotaNet] QuotaNet is ALREADY RUNNING (non-elevated, enforcement unavailable) "
        f"at http://{HOST}:{port}.",
        flush=True,
    )
    print(
        "[QuotaNet] To enable enforcement, close the existing window first, then run start.bat again.",
        flush=True,
    )
    logger.warning("Duplicate startup refused: non-elevated server already running on port %s", port)
    return False


def run_server(args: argparse.Namespace) -> int:
    """Acquire single-instance lock, initialize engine, and run uvicorn in the foreground."""
    if not _prepare_existing_instance(args.port, elevated=is_admin()):
        return 3

    server_mutex = _acquire_mutex(SERVER_MUTEX)
    if server_mutex is None:
        print("[QuotaNet] ERROR: Another QuotaNet server instance holds the instance lock.", flush=True)
        logger.error("Server mutex already held; refusing duplicate instance")
        return 3

    try:
        # Imported lazily so launcher diagnostics do not require the FastAPI stack.
        import uvicorn

        from .main import app, engine

        config = uvicorn.Config(app, host=args.host, port=args.port, log_level="info")
        uvicorn_server = uvicorn.Server(config)
        import app.main as main_module

        main_module._uvicorn_server = uvicorn_server
        main_module._listen_address = f"{args.host}:{args.port}"

        logger.info("FastAPI server starting on http://%s:%s", args.host, args.port)
        print(f"[QuotaNet] API dashboard: http://{args.host}:{args.port}", flush=True)
        uvicorn_server.run()
        logger.info("FastAPI server stopped cleanly")
        print("[QuotaNet] Server stopped.", flush=True)
        return 0
    except KeyboardInterrupt:
        logger.info("KeyboardInterrupt received; shutting down")
        print("[QuotaNet] Server stopped by user.", flush=True)
        return 0
    except BaseException:
        logger.exception("QuotaNet server crashed")
        traceback.print_exc()
        pause_console(args, "[QuotaNet] Startup/runtime FAILED. See logs\\quotanet.log for the full traceback.")
        return 1
    finally:
        _release_mutex(server_mutex)


def main(argv: list[str] | None = None) -> int:
    # Dump the Python stack on a native crash instead of dying silently with
    # only an exit code (e.g. 0xC0000005) in the parent's log.
    try:
        import faulthandler

        faulthandler.enable()
    except Exception:
        pass
    raw_args = list(sys.argv[1:] if argv is None else argv)
    args = parse_args(raw_args)
    os.chdir(BASE_DIR)
    configure_logging()
    log_environment("Launcher started", args)

    ensure_dirs()

    try:
        if is_admin():
            logger.info("Process already has Administrator privileges; no UAC elevation needed")
        elif args.no_elevate:
            logger.info("Elevation skipped (--no-elevate); enforcement will be unavailable")
            print("[QuotaNet] Starting WITHOUT Administrator privileges: monitoring and enforcement unavailable.", flush=True)
        elif args.elevated_child:
            logger.error("Elevated child started without Administrator privileges; refusing to run server")
            print("[QuotaNet] ERROR: Elevated child process is not Administrator. Aborting.", flush=True)
            return 1
        else:
            existing = get_server_status(args.port)
            if existing is not None and existing.get("is_admin"):
                print(
                    f"[QuotaNet] QuotaNet is already running (elevated) at http://{HOST}:{args.port}",
                    flush=True,
                )
                logger.warning("Duplicate startup refused before elevation: elevated server already running")
                return 3

            print("[QuotaNet] Administrator privileges are required to load the signed WinDivert driver.", flush=True)
            print("[QuotaNet] Requesting UAC elevation ...", flush=True)
            logger.info("UAC elevation requested (forwarded args: %s)", raw_args)
            forwarded = [a for a in raw_args if a not in ("--no-pause", "--request-elevation")]
            try:
                code, error_text = elevate(forwarded)
            except ElevationCancelled as exc:
                logger.warning("UAC elevation cancelled by user: %s", exc)
                pause_console(
                    args,
                    "[QuotaNet] UAC elevation was CANCELLED by the user. "
                    "QuotaNet did NOT start; no traffic control is active.",
                )
                return 1223
            except Exception:
                logger.exception("UAC elevation failed with an exception")
                traceback.print_exc()
                pause_console(args, "[QuotaNet] UAC elevation FAILED. See logs\\quotanet.log for details.")
                return 1

            if code != 0 or error_text:
                logger.error("Elevated process exited with code=%s stderr=%s", code, error_text)
                if error_text:
                    print(error_text, flush=True)
                pause_console(
                    args,
                    f"[QuotaNet] Elevated process FAILED (exit code {code}). "
                    "See logs\\quotanet.log for details.",
                )
                return code or 1

            logger.info("Elevated process exited cleanly with code=%s", code)
            print("[QuotaNet] Elevated server exited.", flush=True)
            return 0

        log_environment("Elevated server starting" if args.elevated_child else "Server starting", args)
        return run_server(args)
    except BaseException:
        logger.exception("Launcher crashed")
        traceback.print_exc()
        pause_console(args, "[QuotaNet] Launcher FAILED. See logs\\quotanet.log for the full traceback.")
        return 1


if __name__ == "__main__":
    sys.exit(main())
