"""Redacted JSONL export of one whole session, as one generation of the store.

Only redacted bytes are ever written. The output stays ``export.jsonl.partial`` until every page is
committed and re-checked; an interrupted export is never resumed, because the snapshot it read from
cannot be reattached. A writable handle pins one read transaction; a read-only one cannot, so any
commit during the export fails it.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import uuid
from collections.abc import Callable
from pathlib import Path
from typing import Any

from agent.redact import redact_sensitive_text
from persistence.conversation.messages import TranscriptRead, TranscriptView

FORMAT = "hermes.redacted-session-export/1"
REDACTION_PROFILE = "redact_sensitive_text(force=True, redact_url_credentials=True)"
ATTACHMENT_OMITTED = "[attachment body omitted]"
_MAX_PASSES = 5
_BASE64_DATA_URI = re.compile(r"data:[\w.+/-]*(?:;[\w.+=-]+)*;base64,[A-Za-z0-9+/=_-]+")


class ExportError(Exception):
    """An export that must not be treated as complete. The text never carries message content."""


def _redact(text: str) -> str:
    """Redact until the text stops changing: one pass can leave the head and tail of a token that a
    second pass then masks whole."""
    for _ in range(_MAX_PASSES):
        masked = redact_sensitive_text(text, force=True, redact_url_credentials=True)
        if masked == text:
            return masked
        text = masked
    raise ExportError("redaction did not settle on a stable result")


def redact_record(row: dict[str, Any]) -> tuple[dict[str, Any], int]:
    """One stored wire row as an export record, and the number of attachment bodies dropped from it.

    ``session_id`` and the row id (renamed ``message_id``) are kept verbatim; every other string,
    nested dict keys included, goes through the redactor.
    """
    omitted = 0

    def _clean(value: Any) -> Any:
        nonlocal omitted
        if isinstance(value, str):
            value, found = _BASE64_DATA_URI.subn(ATTACHMENT_OMITTED, value)
            omitted += found
            return _redact(value)
        if value is None or isinstance(value, (bool, int, float)):
            return value
        if isinstance(value, list):
            return [_clean(item) for item in value]
        if isinstance(value, dict):
            # {"type": "base64", "data": ...} and {"input_audio": {"data": ...}} carry raw bytes.
            if value.get("type") == "base64" and "data" in value:
                omitted += 1
                value = {**value, "data": ATTACHMENT_OMITTED}
            audio = value.get("input_audio")
            if isinstance(audio, dict) and "data" in audio:
                omitted += 1
                value = {**value, "input_audio": {**audio, "data": ATTACHMENT_OMITTED}}
            out: dict[str, Any] = {}
            for key, item in value.items():
                masked = _clean(str(key))
                unique, n = masked, 2
                while unique in out:
                    unique, n = f"{masked}#{n}", n + 1
                out[unique] = _clean(item)
            return out
        raise ExportError(f"unsupported value type {type(value).__name__}")

    message_id = int(row["id"])
    record: dict[str, Any] = {"session_id": row["session_id"], "message_id": message_id}
    try:
        for key, value in row.items():
            if key not in ("id", "session_id"):
                record[key] = _clean(value)
    except ExportError as error:
        raise ExportError(f"message {message_id}: {error}") from None
    except Exception:  # health: allow BLE001 -- any redactor error may quote the raw text; fail without it
        raise ExportError(f"message {message_id}: redaction failed") from None
    return record, omitted


def id_fingerprint(ids: list[int]) -> str:
    return hashlib.sha256("\n".join(map(str, ids)).encode()).hexdigest()


def _pages(store: Any, session_id: str, page_size: int):
    """Keyset pages over every stored row, rewound ones included, in id order."""
    last = None
    while True:
        rows = store.messages.read_transcript(
            session_id, TranscriptRead(view=TranscriptView.ALL, limit=page_size, after_id=last))
        if not rows:
            return
        for row in rows:
            if last is not None and int(row.id) <= int(last):
                raise ExportError("message ids are not strictly increasing across pages")
            last = row.id
        yield rows


def _open_private(path: Path, flags: int) -> int:
    return os.open(path, os.O_WRONLY | os.O_CREAT | flags, 0o600)


def _write_private(path: Path, data: bytes, flags: int) -> None:
    descriptor = _open_private(path, flags)
    with os.fdopen(descriptor, "wb") as handle:
        handle.write(data)
        handle.flush()
        os.fsync(handle.fileno())


def _write_manifest(out_dir: Path, manifest: dict[str, Any]) -> None:
    staged = out_dir / "manifest.json.tmp"
    _write_private(staged, json.dumps(manifest, indent=2).encode(), os.O_TRUNC)
    os.replace(staged, out_dir / "manifest.json")


def _verify_pages(data: bytes, pages: list[dict[str, Any]]) -> None:
    offset = 0
    for page in pages:
        chunk = data[offset:offset + page["bytes"]]
        if hashlib.sha256(chunk).hexdigest() != page["sha256"]:
            raise ExportError("a committed page no longer matches its hash")
        offset += page["bytes"]
    if offset != len(data):
        raise ExportError("output holds bytes outside the committed pages")


def export_session_redacted(
    store: Any,
    session_id: str,
    out_dir: Path,
    *,
    page_size: int = 500,
    checkpoint: Callable[[str, int], None] | None = None,
) -> dict[str, Any]:
    """Write ``out_dir/export.jsonl`` and ``out_dir/manifest.json`` for exactly ``session_id``.

    ``out_dir`` must not exist. ``checkpoint(stage, page_number)`` is called after the start manifest,
    after each page write and after each page commit.
    """
    out_dir = Path(out_dir)
    notify = checkpoint or (lambda stage, page: None)
    if page_size < 1:
        raise ExportError("page size must be at least 1")
    if out_dir.exists():
        raise ExportError("output directory already exists; an export is never continued or overwritten")
    if not session_id or _redact(session_id) != session_id:
        raise ExportError("session id is empty or looks like a credential; it cannot be preserved")

    with store.messages.read_snapshot() as consistent:
        def _require_one_generation() -> None:
            # A read-only store cannot pin a transaction; there ``consistent()`` turns false on any commit.
            if not consistent():
                raise ExportError("the store changed while it was read; stop its writers and export again")
        if store.sessions.get(session_id) is None:
            raise ExportError("no session has exactly that id")
        expected = [int(row.id) for rows in _pages(store, session_id, page_size) for row in rows]

        out_dir.mkdir(mode=0o700, parents=True)
        manifest: dict[str, Any] = {
            "format": FORMAT,
            "export_id": uuid.uuid4().hex,
            "status": "incomplete",
            "session_id": session_id,
            "snapshot_pinned": consistent.pinned,
            "view": TranscriptView.ALL.value,
            "lineage_expanded": False,
            "redaction_profile": REDACTION_PROFILE,
            "expected_rows": len(expected),
            "id_fingerprint": id_fingerprint(expected),
            "attachment_bodies_omitted": 0,
            "pages": [],
        }
        _write_manifest(out_dir, manifest)
        notify("manifest_started", 0)

        partial = out_dir / "export.jsonl.partial"
        _write_private(partial, b"", os.O_EXCL)
        written: list[int] = []
        for number, rows in enumerate(_pages(store, session_id, page_size), start=1):
            _require_one_generation()
            lines, omitted = [], 0
            for row in rows:
                record, dropped = redact_record(row.as_wire_row())
                omitted += dropped
                try:
                    lines.append(json.dumps(record, ensure_ascii=False, allow_nan=False) + "\n")
                    written.append(record["message_id"])
                except ValueError:
                    raise ExportError(f"message {record['message_id']}: not representable as JSON") from None
            data = "".join(lines).encode("utf-8")
            _write_private(partial, data, os.O_APPEND)
            notify("page_written", number)
            manifest["attachment_bodies_omitted"] += omitted
            manifest["pages"].append({
                "records": len(rows),
                "first_id": int(rows[0].id),
                "last_id": int(rows[-1].id),
                "bytes": len(data),
                "sha256": hashlib.sha256(data).hexdigest(),
            })
            _write_manifest(out_dir, manifest)
            notify("page_committed", number)
        _require_one_generation()

    if written != expected:
        raise ExportError("exported ids differ from the snapshot's ids")
    data = partial.read_bytes()
    _verify_pages(data, manifest["pages"])
    os.replace(partial, out_dir / "export.jsonl")
    manifest.update(status="complete", sha256=hashlib.sha256(data).hexdigest())
    _write_manifest(out_dir, manifest)
    return manifest
