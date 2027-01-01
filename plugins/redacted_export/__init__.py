"""Redacted full-session export: one operator CLI command, no model tools."""

from __future__ import annotations

from .cli import redacted_export_command, register_cli


def register(ctx) -> None:
    ctx.register_cli_command(
        name="redacted-export",
        help="Export one whole session as redacted JSONL, and verify it",
        setup_fn=register_cli,
        handler_fn=redacted_export_command,
        description=(
            "Write every stored message of one session, with its original ids, to redacted JSONL "
            "read from a single snapshot. 'sessions export' is not changed."
        ),
    )
