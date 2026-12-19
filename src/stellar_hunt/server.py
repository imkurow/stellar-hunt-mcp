"""CLI entry point: ``stellar-hunt --profile NAME [--check]``."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .app import App
from .config import ConfigError, load_profile
from .privacy import redact
from .tools import alerts, entity, hunt, logs, meta, ops, ransomware, report, team, triage

MODULES = (meta, triage, alerts, entity, logs, hunt, ransomware, ops, report, team)


def build_app(profile_name: str, config_dir: Path | None = None) -> App:
    profile = load_profile(profile_name, config_dir=config_dir)
    app = App(profile)
    for module in MODULES:
        module.register(app)
    return app


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="stellar-hunt", description=__doc__)
    parser.add_argument("--profile", required=True, help="profile name (~/.config/stellar-hunt/<name>.env)")
    parser.add_argument("--config-dir", type=Path, default=None,
                        help="directory holding <profile>.env (default $XDG_CONFIG_HOME/stellar-hunt)")
    parser.add_argument("--check", action="store_true", help="probe Stellar, print health and exit")
    args = parser.parse_args(argv)
    try:
        app = build_app(args.profile, args.config_dir)
    except ConfigError as exc:
        print(f"config error: {exc}", file=sys.stderr)
        return 2
    if args.check:
        mode, source = app.mode.effective()
        report = {
            "profile": app.profile.name, "host": app.profile.host, "mode": mode, "mode_source": source,
            "pii": app.profile.pii_mode,
            "capabilities": {k: v.to_dict() for k, v in app.caps.items()},
            "tools_registered": len(app.registered), "tools": sorted(app.registered),
            "tools_skipped": app.skipped,
        }
        # Probe reasons quote Stellar error bodies: redact and mask them like any tool output.
        print(json.dumps(app.privacy.mask(redact(report)), indent=2))
        return 0
    app.mcp.run()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
