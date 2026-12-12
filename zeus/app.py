"""Application bootstrap: services, window, startup overlay, CLI passthrough.

Run as ``zeus`` (after installation) or ``py -m zeus``. Any argument that the
GUI does not own is forwarded to the supplied engine's own command line, so
the original tool remains fully usable and unchanged.
"""
from __future__ import annotations

import argparse
import logging
import os
import sys
import traceback
from pathlib import Path

from PySide6.QtCore import Qt, QTimer
from PySide6.QtGui import QIcon
from PySide6.QtWidgets import QApplication, QMessageBox

from .ai_client import AIClient
from .audio import AudioEngine
from .config import Config
from .constants import app_root, data_dir
from .context import AppContext
from .database import Database
from .engine_service import EngineService, EngineUnavailable
from .main_window import MainWindow
from .operations import OperationController
from .secrets import SecretStore
from .security import ApprovalEngine
from .startup import StartupOverlay
from .telemetry import Telemetry
from .theme import ThemeManager
from .workspaces import WORKSPACES

log = logging.getLogger("zeus.app")

ENGINE_FLAGS = {
    "--root", "--lhost", "--lport", "--listener", "--wordlist", "--allow", "--deny",
    "--opsec", "--region", "--vault-pass", "--keyfile", "--plan-only", "--evolve",
    "--json", "--quiet", "--selftest", "--cert-probe", "--leak-check", "--pool",
    "--vault-init", "--vault-rotate", "--new-identity", "--rotate-mac",
    "--listener-test", "--wg",
}


def _parse(argv: list[str]) -> tuple[argparse.Namespace, list[str]]:
    parser = argparse.ArgumentParser(
        prog="zeus", add_help=True,
        description="ZEUS v9.3 Ã¢â‚¬â€ native PySide6 security operations platform")
    parser.add_argument("--version", action="store_true", help="print version and exit")
    parser.add_argument("--data-dir", default="", help="override the data directory")
    parser.add_argument("--no-intro", action="store_true", help="skip the intro")
    parser.add_argument("--engine", action="store_true",
                        help="forward every remaining argument to the engine CLI")
    parser.add_argument("--list-workspaces", action="store_true")
    parser.add_argument("--settings", action="store_true",
                        help="open the settings dialog after startup")
    args, rest = parser.parse_known_args(argv)
    return args, rest


def _configure_logging() -> None:
    root = data_dir()
    root.mkdir(parents=True, exist_ok=True)
    handler = logging.FileHandler(root / "zeus-app.log", encoding="utf-8")
    handler.setFormatter(logging.Formatter(
        "%(asctime)s %(levelname)-7s %(name)s: %(message)s"))
    root_logger = logging.getLogger("zeus")
    root_logger.setLevel(logging.INFO)
    if not any(isinstance(h, logging.FileHandler) for h in root_logger.handlers):
        root_logger.addHandler(handler)


def _forward_to_engine(argv: list[str]) -> int:
    """Run the supplied engine's own main() with the user's arguments."""
    service = None
    try:
        service = EngineService(data_dir(), data_dir() / "zeus.db")
        engine = service.engine
    except EngineUnavailable as exc:
        print(f"engine unavailable: {exc}", file=sys.stderr)
        return 2
    finally:
        if service is not None:
            # keep the module alive; the engine's CLI owns its own lifecycle
            pass
    previous = sys.argv
    sys.argv = ["zeus"] + argv
    try:
        return int(engine.main() or 0)
    except SystemExit as exc:
        return int(exc.code or 0)
    except Exception:
        traceback.print_exc()
        return 1
    finally:
        sys.argv = previous


def build_context(app: QApplication) -> tuple[AppContext, OperationController]:
    root = data_dir()
    root.mkdir(parents=True, exist_ok=True)
    config = Config(root)
    issues = config.validate()
    for issue in issues:
        log.warning("config: %s", issue)

    db = Database(root / "zeus.db")
    engine = EngineService(root, db.path)
    try:
        engine.scan_timeout = max(0.1, min(5.0, float(config.get("network.scan_timeout", 0.55))))
    except (TypeError, ValueError):
        pass
    approvals = ApprovalEngine(db, config)
    telemetry = Telemetry()
    audio = AudioEngine(config, root)
    secrets = SecretStore(root)
    ai = AIClient(config, secrets)
    theme_manager = ThemeManager(app, config)
    theme_manager.apply()

    ctx = AppContext(config=config, database=db, engine=engine, approvals=approvals,
                     telemetry=telemetry, audio=audio, secrets=secrets, ai=ai,
                     theme_manager=theme_manager)
    controller = OperationController(db, engine, approvals, scope=ctx.scope)
    return ctx, controller


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)

    if any(argument in ENGINE_FLAGS or argument.split("=")[0] in ENGINE_FLAGS
           for argument in argv):
        return _forward_to_engine(argv)

    args, rest = _parse(argv)
    if args.version:
        from . import __version__
        print(f"ZEUS {__version__}")
        return 0
    if args.list_workspaces:
        print("\n".join(sorted(["ops", *WORKSPACES])))
        return 0
    if args.engine or rest:
        return _forward_to_engine([*rest])

    if args.data_dir:
        os.environ["ZEUS_DATA_DIR"] = str(Path(args.data_dir).expanduser().resolve())

    QApplication.setAttribute(Qt.ApplicationAttribute.AA_ShareOpenGLContexts, True)
    app = QApplication(sys.argv[:1])
    app.setApplicationName("ZEUS")
    app.setApplicationDisplayName("ZEUS")
    app.setOrganizationName("ZEUS")
    app.setDesktopFileName("zeus")
    icon_path = app_root() / "assets" / "zeus.png"
    if icon_path.exists():
        app.setWindowIcon(QIcon(str(icon_path)))

    _configure_logging()
    try:
        ctx, controller = build_context(app)
    except Exception as exc:
        log.exception("startup failed")
        QMessageBox.critical(None, "ZEUS failed to start",
                            f"{type(exc).__name__}: {exc}\n\n"
                            f"Logs: {data_dir() / 'zeus-app.log'}")
        return 1

    window = MainWindow(ctx, controller)
    window.show()
    if args.settings:
        QTimer.singleShot(0, window.open_settings)

    show_intro = (cfg_bool(ctx, "app.startup_intro", True)
                  and not args.no_intro
                  and not os.environ.get("ZEUS_NO_INTRO"))
    if show_intro:
        armed = ""
        state = ctx.approvals.auto_state()
        if ctx.approvals.armed():
            tiers = "/".join(state.get("tiers", []))
            armed = f"AUTO-APPROVE ARMED Ã‚Â· {state.get('level')} {tiers}"
        overlay = StartupOverlay(ctx.theme, ctx, window,
                                 reduced_motion=ctx.theme.reduced_motion,
                                 armed=armed)
        overlay.setGeometry(window.rect())
        overlay.start()
        window._intro = overlay
    else:
        ctx.notify("ZEUS ready", "ok")

    QTimer.singleShot(0, lambda: ctx.play("boot"))
    try:
        return app.exec()
    finally:
        shutdown(ctx)


def shutdown(ctx=None) -> None:
    """Release everything the process holds so files are not left locked.

    Without this, the SQLite database, the store connection and the log file stay
    open after the window closes, so a temporary data directory cannot be removed
    and the next start-up contends for the same files. Every step is best-effort:
    a failure here must not turn a clean exit into a crash.
    """
    from contextlib import suppress

    if ctx is not None:
        for name in ("engine", "store", "approvals", "db", "secrets"):
            resource = getattr(ctx, name, None)
            closer = getattr(resource, "close", None)
            if callable(closer):
                with suppress(Exception):
                    closer()
    # Flush and detach file handlers so the log file is released on Windows.
    for name in ("zeus", "zeus.app", "zeus.engine"):
        logger = logging.getLogger(name)
        for handler in list(logger.handlers):
            with suppress(Exception):
                handler.flush()
                if isinstance(handler, logging.FileHandler):
                    logger.removeHandler(handler)
                    handler.close()
    logging.shutdown()


def run() -> None:
    """Console-script entry point declared in ``pyproject.toml``."""
    raise SystemExit(main())


def cfg_bool(ctx, key: str, default: bool = False) -> bool:
    try:
        return bool(ctx.config.get(key, default))
    except Exception:
        return default


if __name__ == "__main__":
    raise SystemExit(main())
