"""Command line entry point for the external ZEUS integration adapter."""
from __future__ import annotations

import argparse
import contextlib
import json
import logging
import os
import sys
from pathlib import Path
from typing import Any

from . import __version__
from .auth import IntegrationAuth
from .config import IntegrationConfig, provider_profiles_from_environment
from .errors import IntegrationError
from .util import json_safe


def _configure_logging(verbose: bool = False) -> None:
    level = logging.DEBUG if verbose else logging.INFO
    logging.basicConfig(
        level=level, stream=sys.stderr,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s")


def _add_data_dir(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--data-dir", default=None,
                        help="ZEUS data directory (default: ZEUS's normal data dir)")


def _resolve_zeus_data_dir(data_dir: str | os.PathLike | None) -> Path:
    if data_dir is not None:
        return Path(data_dir).expanduser().resolve()
    from zeus.constants import data_dir as zeus_data_dir
    return Path(zeus_data_dir()).expanduser().resolve()


def _read_zeus_config(data_dir: Path) -> dict:
    path = data_dir / "config.json"
    if not path.is_file():
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def _prepare(data_dir: Path) -> dict:
    data_dir.mkdir(parents=True, exist_ok=True)
    integration_dir = data_dir / "integration"
    integration_dir.mkdir(parents=True, exist_ok=True)
    zeus_config = _read_zeus_config(data_dir)
    config = IntegrationConfig(integration_dir, zeus_config=zeus_config)
    auth = IntegrationAuth(integration_dir, config=config)
    return {
        "ok": True,
        "zeus_data_dir": str(data_dir),
        "integration_dir": str(integration_dir),
        "config": str(config.path),
        "config_created": bool(config.created),
        "providers_seeded": sorted(config.get("providers", {}).keys()),
        "token_files": auth.token_files(),
        "tokens": auth.list_tokens(),
        "opencomputer_tested": False,
    }


def _bootstrap_runtime(args, *, start_tasks: bool = True):
    from .runtime import ZeusRuntime
    # ZEUS startup diagnostics must not corrupt JSON output or MCP stdout.
    with contextlib.redirect_stdout(sys.stderr):
        runtime = ZeusRuntime(data_dir=args.data_dir, start_tasks=start_tasks)
    return runtime


def _cmd_prepare(args) -> int:
    data_dir = _resolve_zeus_data_dir(getattr(args, "data_dir", None))
    result = _prepare(data_dir)
    print(json.dumps(json_safe(result), indent=2, sort_keys=True))
    return 0


def _cmd_tokens(args) -> int:
    data_dir = _resolve_zeus_data_dir(getattr(args, "data_dir", None))
    integration_dir = data_dir / "integration"
    integration_dir.mkdir(parents=True, exist_ok=True)
    config = IntegrationConfig(integration_dir, zeus_config=_read_zeus_config(data_dir))
    auth = IntegrationAuth(integration_dir, config=config)
    action = getattr(args, "tokens_action", None) or "list"
    if action == "issue":
        result = auth.issue_token(role=args.role, label=args.label or "")
        # Plaintext token is shown once on explicit CLI issuance; never logged.
        print(json.dumps(json_safe(result), indent=2, sort_keys=True))
        return 0
    if action == "revoke":
        ok = auth.revoke(str(args.id))
        print(json.dumps({"ok": ok, "revoked": args.id}, indent=2))
        return 0 if ok else 1
    print(json.dumps({"tokens": auth.list_tokens(),
                      "token_files": auth.token_files()}, indent=2, sort_keys=True))
    return 0


def _cmd_discover(args) -> int:
    runtime = _bootstrap_runtime(args)
    try:
        result = runtime.discover(query=args.query or "",
                                  refresh=args.refresh)
        if args.summary:
            summary = {
                "ok": True,
                "capabilities": result["boundary"]["capabilities"],
                "boundary_methods": result["boundary"]["methods"],
                "agents": result["agents"]["agent_count"],
                "agent_actions": result["agents"]["action_count"],
                "orchestration_roles": len(result["agents"]["orchestration"].get("roles", [])),
                "modules": result["modules"]["count"],
                "workspaces": result["modules"]["workspace_count"],
                "tools": result["tools"]["count"],
                "tools_by_category": result["tools"]["by_category"],
                "capability_domains": [
                    {"category": item["category"], "available": item["available"],
                     "tool_count": item.get("tool_count", 0)}
                    for item in result["capability_domains"]],
                "blockchain_smart_contract": result["blockchain_smart_contract"],
                "opencomputer_tested": result["opencomputer_reference"]["opencomputer_tested"],
            }
            if args.query:
                summary["matches"] = result.get("matches", [])
            print(json.dumps(json_safe(summary), indent=2, sort_keys=True))
        else:
            # Keep full module/agent metadata available but not overwhelming.
            print(json.dumps(json_safe(result), indent=2, sort_keys=True))
        return 0
    finally:
        runtime.close()


def _cmd_status(args) -> int:
    runtime = _bootstrap_runtime(args, start_tasks=False)
    try:
        print(json.dumps(json_safe(runtime.status()), indent=2, sort_keys=True))
        return 0
    finally:
        runtime.close()


def _cmd_serve(args) -> int:
    from .http_api import IntegrationHttpServer
    runtime = _bootstrap_runtime(args)
    server = IntegrationHttpServer(runtime, host=args.host, port=args.port)
    ready = {
        "ok": True,
        "service": "zeus-integration-http",
        "version": __version__,
        "base_url": server.base_url,
        "health_url": server.base_url + "/health",
        "api_base": server.base_url + "/api/v1",
        "token_files": runtime.auth.token_files(),
        "opencomputer_tested": False,
        "note": "OpenComputer is not installed; this interface is ready for a future adapter.",
    }
    print(json.dumps(json_safe(ready), sort_keys=True), flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.shutdown()
        runtime.close()
    return 0


def _cmd_mcp(args) -> int:
    from .mcp_server import MCPServer
    real_stdout = sys.stdout
    runtime = None
    try:
        with contextlib.redirect_stdout(sys.stderr):
            from .runtime import ZeusRuntime
            runtime = ZeusRuntime(data_dir=args.data_dir)
        server = MCPServer(runtime, role=args.role,
                           stdin=sys.stdin.buffer, stdout=real_stdout.buffer)
        return server.run()
    finally:
        if runtime is not None:
            runtime.close()


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="zeus-integration",
        description="External OpenComputer integration adapter for ZEUS v9.3 "
                    "(non-invasive; OpenComputer is not installed).")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    parser.add_argument("--verbose", action="store_true")
    _add_data_dir(parser)
    sub = parser.add_subparsers(dest="command", required=True)

    p_prepare = sub.add_parser("prepare", help="prepare config/tokens without booting ZEUS")
    _add_data_dir(p_prepare)
    p_prepare.set_defaults(func=_cmd_prepare)

    p_tokens = sub.add_parser("tokens", help="manage integration bearer tokens")
    _add_data_dir(p_tokens)
    tokens_sub = p_tokens.add_subparsers(dest="tokens_action")
    tokens_sub.add_parser("list")
    t_issue = tokens_sub.add_parser("issue")
    t_issue.add_argument("--role", default="operator", choices=["operator", "observer"])
    t_issue.add_argument("--label", default="")
    t_revoke = tokens_sub.add_parser("revoke")
    t_revoke.add_argument("--id", required=True)
    p_tokens.set_defaults(func=_cmd_tokens)

    p_discover = sub.add_parser("discover", help="dynamic discovery snapshot")
    _add_data_dir(p_discover)
    p_discover.add_argument("--query", default="")
    p_discover.add_argument("--refresh", action="store_true", default=True)
    p_discover.add_argument("--summary", action="store_true")
    p_discover.set_defaults(func=_cmd_discover)

    p_status = sub.add_parser("status", help="integration/platform status")
    _add_data_dir(p_status)
    p_status.set_defaults(func=_cmd_status)

    p_serve = sub.add_parser("serve", help="start authenticated local HTTP API")
    _add_data_dir(p_serve)
    p_serve.add_argument("--host", default=None)
    p_serve.add_argument("--port", type=int, default=None)
    p_serve.set_defaults(func=_cmd_serve)

    p_mcp = sub.add_parser("mcp", help="run MCP stdio server")
    _add_data_dir(p_mcp)
    p_mcp.add_argument("--role", default="operator", choices=["operator", "observer"])
    p_mcp.set_defaults(func=_cmd_mcp)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    _configure_logging(bool(getattr(args, "verbose", False)))
    try:
        return int(args.func(args) or 0)
    except IntegrationError as exc:
        print(json.dumps(exc.as_dict(), sort_keys=True), file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        return 130
    except Exception as exc:
        logging.getLogger("zeus_integration.cli").exception("command failed")
        print(json.dumps({"ok": False, "error": {
            "code": type(exc).__name__, "message": str(exc)}}, sort_keys=True),
            file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
