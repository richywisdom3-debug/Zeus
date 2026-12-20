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
import threading
import traceback
from contextlib import suppress
from pathlib import Path

from PySide6.QtCore import Qt, QtMsgType, QTimer, qInstallMessageHandler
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
        description="ZEUS v9.3 — native PySide6 security operations platform")
    parser.add_argument("--version", action="store_true", help="print version and exit")
    parser.add_argument("--data-dir", default="", help="override the data directory")
    parser.add_argument("--no-intro", action="store_true", help="skip the intro")
    parser.add_argument("--engine", action="store_true",
                        help="forward every remaining argument to the engine CLI")
    parser.add_argument("--list-workspaces", action="store_true")
    parser.add_argument("--workspace", default="",
                        help="open this workspace on startup (e.g. terminal); "
                             "see --list-workspaces")
    parser.add_argument("--serve", action="store_true", help="run the authenticated API without a window")
    parser.add_argument("--no-api", action="store_true",
                        help="do not start the network API with the window")
    parser.add_argument("--host", default="127.0.0.1", help="API bind address (default loopback)")
    parser.add_argument("--port", type=int, default=8765, help="API port")
    parser.add_argument("--remote", action="store_true",
                        help="explicitly permit non-loopback HTTP")
    parser.add_argument("--api-tls", action="store_true",
                        help="serve the network API over TLS (self-signed certificate "
                             "provisioned under the data directory unless api.tls_cert/"
                             "api.tls_key are set)")
    parser.add_argument("--settings", action="store_true",
                        help="open the settings dialog after startup")
    parser.add_argument("--enable-operator-shell", action="store_true",
                        help="switch the approved local command shell ON for this machine and exit")
    parser.add_argument("--disable-operator-shell", action="store_true",
                        help="switch the approved local command shell OFF for this machine and exit")
    parser.add_argument("--enable-control", action="store_true",
                        help="arm human-equivalent machine control for this machine and exit "
                             "(every action still needs its own approval)")
    parser.add_argument("--disable-control", action="store_true",
                        help="disarm human-equivalent machine control for this machine and exit")
    parser.add_argument("--enable-autonomous-control", action="store_true",
                        help="let machine-control calls run without a per-call human approval "
                             "for this machine and exit")
    parser.add_argument("--disable-autonomous-control", action="store_true",
                        help="require a human approval for every machine-control call again")
    parser.add_argument("--enable-screenshots", action="store_true",
                        help="allow desktop.control.screenshot to capture PNG files and exit")
    parser.add_argument("--disable-screenshots", action="store_true",
                        help="refuse desktop.control.screenshot calls and exit")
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
    install_crash_reporting()


def install_crash_reporting(log_file: Path | None = None) -> None:
    """Record uncaught exceptions instead of losing them.

    Tomorrow's failure mode: the launchers start ZEUS with ``pythonw``, which
    has no console, so an exception during start-up used to kill the process
    with nothing on screen and nothing on disk - the window simply never
    appeared. Every uncaught exception and every Qt slot exception is now
    written to ``zeus-crash.log`` and the same line is logged.
    """
    target = Path(log_file) if log_file else data_dir() / "zeus-crash.log"
    crash_log = logging.getLogger("zeus.crash")
    if getattr(crash_log, "_installed", False):
        return
    crash_log.setLevel(logging.ERROR)
    crash_log.propagate = False
    try:
        target.parent.mkdir(parents=True, exist_ok=True)
        handler = logging.FileHandler(target, encoding="utf-8")
        handler.setFormatter(logging.Formatter("%(asctime)s %(message)s"))
        crash_log.addHandler(handler)
    except Exception:  # a read-only data directory must not block start-up
        handler = logging.StreamHandler(sys.stderr)
        crash_log.addHandler(handler)

    def _excepthook(kind, value, tb) -> None:
        detail = "".join(traceback.format_exception(kind, value, tb))
        if issubclass(kind, KeyboardInterrupt):
            return
        crash_log.error("uncaught exception\n%s", detail)
        log.error("uncaught exception\n%s", detail)

    def _thread_hook(args) -> None:
        detail = "".join(traceback.format_exception(args.exc_type, args.exc_value,
                                                    args.exc_traceback))
        crash_log.error("uncaught exception in thread %s\n%s",
                        getattr(args.thread, "name", "?"), detail)

    def _qt_hook(mode, context, message) -> None:
        # Handled/recursed WARNINGs are Qt's own chatter; only fatal messages
        # (which would terminate the process silently under pythonw) are kept.
        if mode == QtMsgType.QtFatalMsg:
            crash_log.error("Qt fatal: %s", message)

    sys.excepthook = _excepthook
    qInstallMessageHandler(_qt_hook)
    if hasattr(threading, "excepthook"):
        threading.excepthook = _thread_hook
    crash_log._installed = True
    log.info("crash reporting writes uncaught exceptions to %s", target)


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
    from .validation import ValidationService
    # Campaign planning uses the loaded local model when one is reachable, and
    # the deterministic link follower when it is not. Either way the model can
    # only *propose* steps: ExecutionScope still adjudicates every request, so
    # this changes planning quality, never authority.
    planner = None
    if cfg_bool(ctx, "ai.planning", True):
        try:
            from .ai_planner import AIPlanner
            planner = AIPlanner(
                ai, max_steps=int(config.get("ai.plan_steps", 4) or 4),
                call_budget=int(config.get("ai.plan_calls", 3) or 3))
        except Exception:
            log.warning("AI campaign planning unavailable; using the deterministic planner",
                        exc_info=True)
    ctx.validation = ValidationService(db, ctx.scope, ctx.project_id, engine=ctx.engine,
                                       planner=planner)
    # The gate must reach the engine: a decision taken in APPROVALS resumes the
    # campaign it authorised even when no worker thread was waiting for it.
    # The desktop approval channel is installed beside it, not instead of it.
    ctx.validation.attach(getattr(ctx, "approval_channel", None))
    ctx._bootstrap_mission()
    if ctx.approval_channel is not None:
        ctx.approval_channel.set_on_change(ctx.approvals_changed.emit)
    # ...and the Findings Ledger must learn about verified results as they land.
    ctx.validation.on_finding_recorded(lambda _finding_id: ctx.findings_changed.emit())
    controller = OperationController(db, engine, approvals, scope=ctx.scope)
    return ctx, controller


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)

    # Headless research CLI (directive Appendix C): program / analyze / verify /
    # exploit / report. Dispatched before engine-flag forwarding, argparse and
    # any Qt import: its own options include --json/--state-dir, which must not
    # be mistaken for standalone-engine flags, and it needs no display.
    try:
        from .cantina_cli import dispatch_argv, main as _cantina_main
    except Exception:  # the research CLI is optional for the desktop app
        dispatch_argv, _cantina_main = (lambda _argv: False), None  # type: ignore[assignment]
    if _cantina_main is not None and dispatch_argv(argv):
        return int(_cantina_main(argv))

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

    # One-machine switch for the approved command shell (Tier B). Handle it
    # before creating QApplication/services: it only edits a data setting and
    # must work headless (installer/SSH) without a display or database lock.
    if args.enable_operator_shell and args.disable_operator_shell:
        print("choose either --enable-operator-shell or --disable-operator-shell",
              file=sys.stderr)
        return 2
    if args.enable_operator_shell or args.disable_operator_shell:
        from .operator_shell import CONFIG_KEY
        config = Config(data_dir())
        state = bool(args.enable_operator_shell)
        config.set(CONFIG_KEY, state)
        print(f"operator shell {'ENABLED' if state else 'DISABLED'} "
              f"({CONFIG_KEY}={state}) for {data_dir()}", flush=True)
        return 0

    # Same switch for human-equivalent machine control. Arming it does not make
    # anything run: every action still raises its own approval request.
    if args.enable_control and args.disable_control:
        print("choose either --enable-control or --disable-control", file=sys.stderr)
        return 2
    if args.enable_control or args.disable_control:
        from .desktop_control import CONFIG_KEY
        config = Config(data_dir())
        state = bool(args.enable_control)
        config.set(CONFIG_KEY, state)
        print(f"desktop control {'ARMED' if state else 'DISABLED'} "
              f"({CONFIG_KEY}={state}) for {data_dir()}; every action still "
              f"needs its own approval", flush=True)
        return 0
    if args.enable_autonomous_control and args.disable_autonomous_control:
        print("choose either --enable-autonomous-control or "
              "--disable-autonomous-control", file=sys.stderr)
        return 2
    if args.enable_screenshots and args.disable_screenshots:
        print("choose either --enable-screenshots or --disable-screenshots", file=sys.stderr)
        return 2
    if args.enable_screenshots or args.disable_screenshots:
        config = Config(data_dir())
        state = bool(args.enable_screenshots)
        config.set("security.desktop_screenshots", state)
        print(f"desktop screenshots {'ENABLED' if state else 'DISABLED'} "
              f"(security.desktop_screenshots={state}) for {data_dir()}", flush=True)
        return 0
    if args.enable_autonomous_control or args.disable_autonomous_control:
        from .approval_channel import AUTONOMY_CONFIG_KEY
        config = Config(data_dir())
        state = bool(args.enable_autonomous_control)
        config.set(AUTONOMY_CONFIG_KEY, state)
        print(f"autonomous machine control {'ENABLED' if state else 'DISABLED'} "
              f"({AUTONOMY_CONFIG_KEY}={state}) for {data_dir()}; "
              f"desktop.control/system/command run without a per-call approval and "
              f"are audited as approval.autonomous", flush=True)
        return 0

    QApplication.setAttribute(Qt.ApplicationAttribute.AA_ShareOpenGLContexts, True)
    if args.serve:
        # No window is constructed. The offscreen platform also avoids an X11
        # dependency for ThemeManager during headless service bootstrap.
        os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
    app = QApplication(sys.argv[:1])
    app.setApplicationName("ZEUS")
    app.setApplicationDisplayName("ZEUS")
    app.setOrganizationName("ZEUS")
    app.setDesktopFileName("zeus")
    icon_path = app_root() / "assets" / "zeus.png"
    if icon_path.exists():
        app.setWindowIcon(QIcon(str(icon_path)))

    _configure_logging()
    # One instance per data directory, enforced here rather than only in the
    # launcher: a second ``python -m zeus`` would otherwise open the same
    # database and compete for the same API port. The lock is a kernel lock, so
    # it dies with the process and never needs cleaning up by hand.
    from .single_instance import AlreadyRunning, acquire as acquire_instance
    try:
        instance = acquire_instance(data_dir())
    except AlreadyRunning as exc:
        log.warning("not starting: %s", exc)
        print(f"ZEUS is already running: {exc}", file=sys.stderr, flush=True)
        with suppress(Exception):
            QMessageBox(QMessageBox.Icon.Information, "ZEUS is already running",
                        str(exc), parent=None).exec()
        return 3
    try:
        ctx, controller = build_context(app)
        # One-machine switch for the approved command shell (Tier B) was handled
        # before QApplication above; a data setting, never a code default.
        if args.serve:
            code = _serve(ctx, args)
            instance.release()
            return code
        window = MainWindow(ctx, controller)
    except Exception as exc:
        # A start-up failure must be visible. Started from the desktop launcher
        # there is no console, so the dialog and the crash log are the only
        # report the operator gets; silently returning 1 looked like "it does
        # not open".
        log.exception("startup failed")
        _report_startup_failure(app, exc)
        with suppress(Exception):
            shutdown(locals().get("ctx"))
        instance.release()
        return 1

    window.show()
    if args.workspace:
        window.show_workspace(args.workspace)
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
            armed = f"AUTO-APPROVE ARMED · {state.get('level')} {tiers}"
        overlay = StartupOverlay(ctx.theme, ctx, window,
                                 reduced_motion=ctx.theme.reduced_motion,
                                 armed=armed)
        overlay.setGeometry(window.rect())
        overlay.start()
        window._intro = overlay
    else:
        ctx.notify("ZEUS ready", "ok")

    # One launch starts the whole system: window first, then the network API on
    # the same in-process boundary (loopback + bearer token by default).
    _start_embedded_api(ctx, args)
    _log_startup(ctx, window)

    exit_after = os.environ.get("ZEUS_EXIT_AFTER_MS", "").strip()
    if exit_after.isdigit() and int(exit_after) > 0:
        # Lets CI and packaging prove the real launch path completes.
        QTimer.singleShot(int(exit_after), app.quit)

    QTimer.singleShot(0, lambda: ctx.play("boot"))
    try:
        return app.exec()
    finally:
        # Rolls back EVERY object the launch built (window, overlays, timers)
        # before the services are released, so a failed run leaves nothing
        # holding the database or racing the next one.
        with suppress(Exception):
            app.processEvents()
        shutdown(ctx)
        instance.release()


def _report_startup_failure(app: QApplication, exc: BaseException) -> None:
    """Show the start-up error and keep it on disk, even without a console."""
    detail = "".join(traceback.format_exception(type(exc), exc, exc.__traceback__))
    with suppress(Exception):
        logging.getLogger("zeus.crash").error("start-up failed\n%s", detail)
    lines = [line for line in detail.strip().splitlines() if line.strip()]
    tail = "\n".join(lines[-6:]) if lines else f"{type(exc).__name__}: {exc}"
    message = (f"{type(exc).__name__}: {exc}\n\n"
               f"Logs: {data_dir() / 'zeus-app.log'}\n"
               f"       {data_dir() / 'zeus-crash.log'}")
    try:
        from PySide6.QtCore import QThread
        if QThread.currentThread() is app.thread():
            box = QMessageBox(QMessageBox.Icon.Critical, "ZEUS failed to start",
                              message, parent=None)
            box.setDetailedText(tail)
            box.setWindowFlag(Qt.WindowType.WindowStaysOnTopHint, True)
            box.setModal(True)
            box.show()
            box.raise_()
            app.processEvents()
            box.exec()
            return
    except Exception:
        log.warning("could not show the start-up error dialog", exc_info=True)
    print(message, file=sys.stderr, flush=True)


def _api_tls(ctx, args) -> tuple[str, str]:
    """Cert/key for the API listener, or ``("", "")`` for plaintext loopback.

    ``--api-tls`` or ``api.tls = true`` turns encryption on. An explicit
    ``api.tls_cert``/``api.tls_key`` pair is used as-is; otherwise ZEUS
    provisions its own self-signed pair under the data directory, so the switch
    never needs a certificate authority to already exist.
    """
    from .tls import ensure_self_signed

    enabled = bool(getattr(args, "api_tls", False)) or cfg_bool(ctx, "api.tls", False)
    if not enabled:
        return "", ""
    cert = str(ctx.config.get("api.tls_cert", "") or "")
    key = str(ctx.config.get("api.tls_key", "") or "")
    if cert and key:
        return cert, key
    cert_path, key_path = ensure_self_signed(data_dir() / "api",
                                             hosts=(getattr(args, "host", "") or "",))
    return str(cert_path), str(key_path)


def _serve(ctx, args) -> int:
    """Run only the HTTP adapter; no MainWindow or display surface is created."""
    import signal
    import threading
    from .api_server import NetworkApiServer, TokenStore
    client = getattr(ctx, "api", None)
    if client is None:
        print(f"ZEUS API cannot start: in-process boundary unavailable "
              f"({getattr(ctx, 'api_error', '')})", flush=True)
        return 1
    store = TokenStore(ctx.db)
    token = _api_token(store)
    tls_cert, tls_key = _api_tls(ctx, args)
    server = NetworkApiServer(client.server, store, host=args.host, port=args.port,
                              allow_remote=args.remote, db=ctx.db,
                              tls_cert=tls_cert, tls_key=tls_key)
    stopped = threading.Event()
    previous = signal.getsignal(signal.SIGINT)
    signal.signal(signal.SIGINT, lambda *_: stopped.set())
    try:
        server.start()
        # Explicit `--serve` prints the token once; it is also kept in the
        # user-only token file so scripted clients do not need the console.
        print(f"ZEUS API bearer token: {token}", flush=True)
        print(f"ZEUS API token file: {data_dir() / 'api-token.txt'}", flush=True)
        print(f"ZEUS API listening on {server.url}", flush=True)
        if server.ssl_context is not None:
            from .tls import fingerprint
            print(f"ZEUS API TLS certificate: {tls_cert} "
                  f"(sha256 {fingerprint(tls_cert)})", flush=True)
        while not stopped.wait(0.25):
            pass
        return 0
    finally:
        server.stop()
        signal.signal(signal.SIGINT, previous)
        shutdown(ctx)


def _api_token(store) -> str:
    """Return the operator bearer token, creating and persisting it once.

    Only the digest is ever stored in the database, so the plaintext lives in a
    user-only file next to the config. An existing file is reused when it still
    authenticates; otherwise a fresh token is issued and the file rewritten.
    """
    path = data_dir() / "api-token.txt"
    try:
        if path.exists():
            token = path.read_text(encoding="utf-8").strip()
            if token and store.authenticate(token):
                return token
    except OSError:
        pass
    token = store.issue("operator")
    try:
        path.write_text(token + "\n", encoding="utf-8")
        with suppress(OSError):
            os.chmod(path, 0o600)
    except OSError:
        log.warning("could not persist the API token to %s", path)
    return token


def _start_embedded_api(ctx, args) -> None:
    """Start the network API alongside the window, so one launch starts everything.

    Skipped with ``--no-api`` or ``api.auto_start = false``. A failure (for
    example the port is taken by another instance) is reported, never fatal:
    the desktop app keeps working, the API just stays down.
    """
    if getattr(args, "no_api", False):
        log.info("network API not started: --no-api")
        return
    if not cfg_bool(ctx, "api.auto_start", True):
        log.info("network API not started: api.auto_start is false")
        return
    client = getattr(ctx, "api", None)
    if client is None:
        log.warning("network API not started: in-process boundary unavailable (%s)",
                    getattr(ctx, "api_error", "") or "unknown error")
        return
    from .api_server import NetworkApiServer, TokenStore
    try:
        store = TokenStore(ctx.db)
        _api_token(store)
        tls_cert, tls_key = _api_tls(ctx, args)
        server = NetworkApiServer(client.server, store,
                                  host=args.host, port=args.port,
                                  allow_remote=args.remote, db=ctx.db,
                                  tls_cert=tls_cert, tls_key=tls_key)
        server.start()
    except Exception as exc:
        log.warning("network API failed to start: %s", exc, exc_info=True)
        with suppress(Exception):
            ctx.notify("API offline", "warning", f"{type(exc).__name__}: {exc}")
        return
    ctx.api_server = server
    log.info("network API listening on %s (bearer token file: %s)",
             server.url, data_dir() / "api-token.txt")
    with suppress(Exception):
        ctx.notify("API live", "ok", f"{server.url} · token in api-token.txt")


def _log_startup(ctx, window) -> None:
    """Record what the window actually got, so a wrong-looking screen is diagnosable."""
    try:
        sheet = len(ctx.theme.stylesheet())
        nav = getattr(window, "nav", None)
        count = len(getattr(nav, "_buttons", {}) or {}) or len(WORKSPACES)
        log.info("startup: theme=%s accent=%s stylesheet=%d chars workspaces=%d",
                 ctx.theme.palette.name, ctx.theme.accent, sheet, count)
        log.info("startup: fonts mono=%r sans=%r base=%s",
                 ctx.theme.typography.mono, ctx.theme.typography.sans,
                 ctx.theme.typography.base_size)
    except Exception:
        log.warning("startup diagnostics failed", exc_info=True)


def shutdown(ctx=None) -> None:
    """Release everything the process holds so files are not left locked.

    Without this, the SQLite database, the store connection and the log file stay
    open after the window closes, so a temporary data directory cannot be removed
    and the next start-up contends for the same files. Every step is best-effort:
    a failure here must not turn a clean exit into a crash.
    """
    from contextlib import suppress

    if ctx is not None:
        for name in ("api_server", "validation", "engine", "store", "approvals", "db", "secrets"):
            resource = getattr(ctx, name, None)
            closer = getattr(resource, "close", None) or getattr(resource, "stop", None)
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
