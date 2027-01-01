"""Independent check of a finished export against the store.

Shares no code with the exporter: the source is read through the maintenance export (not the keyset
transcript read) and the output is parsed here. The receipt holds counts, fingerprints and verdicts
only.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections import Counter
from pathlib import Path
from typing import Any

from agent.redact import redact_sensitive_text

_BASE64_DATA_URI = re.compile(r"data:[\w.+/-]*(?:;[\w.+=-]+)*;base64,[A-Za-z0-9+/=_-]+")


def _fingerprint(ids: list[int]) -> str:
    return hashlib.sha256("\n".join(map(str, ids)).encode()).hexdigest()


def _looks_redacted(value: Any) -> bool:
    if isinstance(value, str):
        if _BASE64_DATA_URI.search(value):
            return False
        return redact_sensitive_text(value, force=True, redact_url_credentials=True) == value
    if isinstance(value, list):
        return all(_looks_redacted(item) for item in value)
    if isinstance(value, dict):
        return all(_looks_redacted(key) and _looks_redacted(item) for key, item in value.items())
    return True


def _hashes_match(data: bytes, manifest: dict[str, Any]) -> bool:
    offset = 0
    for page in manifest["pages"]:
        if hashlib.sha256(data[offset:offset + page["bytes"]]).hexdigest() != page["sha256"]:
            return False
        offset += page["bytes"]
    return offset == len(data) and hashlib.sha256(data).hexdigest() == manifest.get("sha256")


def verify_export(store: Any, out_dir: Path) -> dict[str, Any]:
    """The receipt for ``out_dir``; ``ok`` only when completeness, hashes and redaction all hold."""
    out_dir = Path(out_dir)
    receipt: dict[str, Any] = {"ok": False, "complete": False}
    try:
        manifest = json.loads((out_dir / "manifest.json").read_text(encoding="utf-8-sig"))
        if manifest["status"] != "complete":
            return receipt
        data = (out_dir / "export.jsonl").read_bytes()
        records = [json.loads(line) for line in data.split(b"\n") if line]
        exported = [record["message_id"] for record in records]
        session_id = manifest["session_id"]
        source = store.maintenance.export_session(session_id, include_inactive=True)
        if source is None:
            return receipt
        expected = [int(message.id) for message in source.messages]
        counts = Counter(exported)
        receipt.update(
            complete=True,
            source_rows=len(expected),
            exported_rows=len(exported),
            unique_ids=len(counts),
            missing_ids=len(set(expected) - set(counts)),
            extra_ids=len(set(counts) - set(expected)),
            duplicate_ids=sum(count - 1 for count in counts.values()),
            id_fingerprint=_fingerprint(exported),
            id_set_matches=set(expected) == set(counts) and len(counts) == len(exported),
            order_matches=exported == expected,
            session_matches=all(record["session_id"] == session_id for record in records),
            hashes_match=_hashes_match(data, manifest),
            redaction_ok=all(
                _looks_redacted({key: value for key, value in record.items() if key != "session_id"})
                for record in records),
        )
    except (OSError, ValueError, KeyError, TypeError):
        return receipt
    receipt["ok"] = all(receipt[key] for key in
                        ("id_set_matches", "order_matches", "session_matches", "hashes_match", "redaction_ok"))
    return receipt
