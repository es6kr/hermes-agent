"""``hermes redacted-export``: run one export, or verify one."""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path

from persistence_assembly import open_persistence_reader, profile_scope
from .writer import ExportError, export_session_redacted
from .verify import verify_export


def register_cli(subparser: argparse.ArgumentParser) -> None:
    actions = subparser.add_subparsers(dest="redacted_export_action", required=True)
    run = actions.add_parser("run", help="Export every stored message of one session, redacted")
    run.add_argument("--session-id", required=True, help="Exact session ID (no prefix, no lineage)")
    run.add_argument("--output", required=True, help="New directory for the export")
    run.add_argument("--page-size", type=int, default=500, help="Messages per committed page")
    check = actions.add_parser("verify", help="Compare a finished export with the session store")
    check.add_argument("--output", required=True, help="Directory written by 'run'")
    subparser.set_defaults(func=redacted_export_command)


def redacted_export_command(args: argparse.Namespace) -> int:
    out_dir = Path(args.output).expanduser()
    try:
        with open_persistence_reader(profile_scope().profile_dir) as store:
            if args.redacted_export_action == "run":
                manifest = export_session_redacted(store, args.session_id, out_dir, page_size=args.page_size)
                print(f"Export complete: {manifest['expected_rows']} messages in {len(manifest['pages'])} pages, "
                      f"id fingerprint {manifest['id_fingerprint'][:12]}. Not verified yet.")
                return 0
            receipt = verify_export(store, out_dir)
            if out_dir.is_dir():
                flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC
                descriptor = os.open(out_dir / "receipt.json", flags, 0o600)
                with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
                    json.dump(receipt, handle, indent=2)
            print(json.dumps(receipt))
            return 0 if receipt["ok"] else 1
    except ExportError as error:
        print(f"Export incomplete: {error}")
        return 1
    except Exception as error:  # health: allow BLE001 -- a traceback could print stored message content
        # A store or filesystem error may quote row content: name the type only.
        print(f"Export failed: {type(error).__name__}")
        return 1
