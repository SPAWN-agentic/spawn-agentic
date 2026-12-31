"""Tamper-evident SHA-256 hash-chained JSONL audit ledger with cross-platform locking and HMAC head anchor."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
import threading
import time
import uuid
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator, Optional

from .gates import scrub_secrets

try:
    import fcntl  # type: ignore[attr-defined]
except ImportError:  # pragma: no cover - Windows fallback
    fcntl = None  # type: ignore[assignment]

try:
    import msvcrt  # type: ignore[attr-defined]
except ImportError:  # pragma: no cover - POSIX
    msvcrt = None  # type: ignore[assignment]

GENESIS_HASH = "0" * 64


@dataclass(frozen=True)
class AuditVerification:
    ok: bool
    entries: int
    last_seq: int
    last_hash: str
    anchor_verified: bool
    error: Optional[str] = None


def _canonical_json(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _compute_entry_hash(record_without_hash: dict[str, Any]) -> str:
    payload = _canonical_json(record_without_hash).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def _scrub_obj(value: Any) -> Any:
    if isinstance(value, str):
        return scrub_secrets(value)
    if isinstance(value, dict):
        return {str(k): _scrub_obj(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_scrub_obj(v) for v in value]
    return value


@contextmanager
def _exclusive_file_lock(lock_path: Path, timeout_s: float = 10.0) -> Iterator[None]:
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    with open(lock_path, "a+b") as lock_fh:
        if fcntl is not None:
            fcntl.flock(lock_fh.fileno(), fcntl.LOCK_EX)
            try:
                yield
            finally:
                fcntl.flock(lock_fh.fileno(), fcntl.LOCK_UN)
        elif msvcrt is not None:  # pragma: no cover - Windows path
            deadline = time.monotonic() + timeout_s
            while True:
                try:
                    lock_fh.seek(0)
                    msvcrt.locking(lock_fh.fileno(), msvcrt.LK_NBLCK, 1)
                    break
                except OSError:
                    if time.monotonic() >= deadline:
                        raise TimeoutError(f"Could not acquire lock on {lock_path}")
                    time.sleep(0.01)
            try:
                yield
            finally:
                lock_fh.seek(0)
                msvcrt.locking(lock_fh.fileno(), msvcrt.LK_UNLCK, 1)
        else:  # pragma: no cover
            yield


class AuditLedger:
    """Append-only SHA-256 hash-chained JSONL ledger with HMAC head .anchor file."""

    def __init__(self, ledger_path: Path | str) -> None:
        self.ledger_path = Path(ledger_path)
        self.anchor_path = Path(f"{self.ledger_path}.anchor")
        self.key_path = self.ledger_path.parent / ".anchor_key"
        self.lock_path = Path(f"{self.ledger_path}.lock")

    def _load_or_create_key(self) -> bytes:
        self.key_path.parent.mkdir(parents=True, exist_ok=True)
        if self.key_path.exists():
            raw = self.key_path.read_text(encoding="utf-8").strip()
            return bytes.fromhex(raw)
        key = secrets.token_bytes(32)
        fd = os.open(str(self.key_path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            os.write(fd, key.hex().encode("ascii"))
            os.fsync(fd)
        finally:
            os.close(fd)
        return key

    def _sign_anchor(self, seq: int, entry_hash: str) -> str:
        key = self._load_or_create_key()
        msg = f"{seq}:{entry_hash}".encode("utf-8")
        return hmac.new(key, msg, hashlib.sha256).hexdigest()

    def _write_anchor(self, seq: int, entry_hash: str) -> None:
        anchor_doc = {
            "last_seq": seq,
            "last_entry_hash": entry_hash,
            "hmac_hex": self._sign_anchor(seq, entry_hash),
            "updated_utc": datetime.now(timezone.utc).isoformat(),
        }
        tid = threading.get_ident()
        tmp = self.anchor_path.parent / f".{self.anchor_path.name}.tmp.{os.getpid()}.{tid}.{uuid.uuid4().hex[:8]}"
        with open(tmp, "w", encoding="utf-8") as fh:
            fh.write(_canonical_json(anchor_doc) + "\n")
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, self.anchor_path)

    def _read_tail_unlocked(self) -> tuple[int, str]:
        if not self.ledger_path.exists() or self.ledger_path.stat().st_size == 0:
            return -1, GENESIS_HASH
        last_line = ""
        with open(self.ledger_path, "r", encoding="utf-8") as fh:
            for line in fh:
                stripped = line.strip()
                if stripped:
                    last_line = stripped
        if not last_line:
            return -1, GENESIS_HASH
        rec = json.loads(last_line)
        if not isinstance(rec, dict):
            raise ValueError("Corrupt ledger tail: expected JSON object.")
        return int(rec["seq"]), str(rec["entry_hash"])

    def append(
        self,
        event_type: str,
        actor: str,
        detail: Optional[dict[str, Any]] = None,
    ) -> dict[str, Any]:
        """Append a secret-scrubbed, hash-chained entry and update the HMAC head anchor."""
        self.ledger_path.parent.mkdir(parents=True, exist_ok=True)
        with _exclusive_file_lock(self.lock_path):
            last_seq, prev_hash = self._read_tail_unlocked()
            seq = last_seq + 1
            body = {
                "seq": seq,
                "timestamp_utc": datetime.now(timezone.utc).isoformat(),
                "event_type": str(event_type),
                "actor": str(actor),
                "detail": _scrub_obj(detail if detail is not None else {}),
                "prev_hash": prev_hash,
            }
            entry_hash = _compute_entry_hash(body)
            record = dict(body)
            record["entry_hash"] = entry_hash

            with open(self.ledger_path, "a", encoding="utf-8") as fh:
                fh.write(_canonical_json(record) + "\n")
                fh.flush()
                os.fsync(fh.fileno())

            self._write_anchor(seq, entry_hash)
            return record

    def read_recent(self, *, limit: int = 20) -> list[dict[str, Any]]:
        """Read up to the last limit valid dict entries from the ledger."""
        if not self.ledger_path.exists():
            return []
        rows: list[dict[str, Any]] = []
        with open(self.ledger_path, "r", encoding="utf-8") as fh:
            for line in fh:
                s = line.strip()
                if not s:
                    continue
                try:
                    rec = json.loads(s)
                    if isinstance(rec, dict):
                        rows.append(rec)
                except json.JSONDecodeError:
                    continue
        return rows[-max(1, int(limit)):]

    def verify(self, *, require_anchor: bool = True) -> AuditVerification:
        """Verify full SHA-256 chain and HMAC-authenticated head anchor."""
        with _exclusive_file_lock(self.lock_path):
            if not self.ledger_path.exists():
                if require_anchor and self.anchor_path.exists():
                    return AuditVerification(
                        ok=False,
                        entries=0,
                        last_seq=-1,
                        last_hash=GENESIS_HASH,
                        anchor_verified=False,
                        error="ANCHOR_WITHOUT_LEDGER: ledger deleted while anchor exists.",
                    )
                if require_anchor and self.key_path.exists() and not self.anchor_path.exists():
                    return AuditVerification(
                        ok=False,
                        entries=0,
                        last_seq=-1,
                        last_hash=GENESIS_HASH,
                        anchor_verified=False,
                        error="LEDGER_AND_ANCHOR_MISSING: anchor key exists while both ledger and anchor are missing.",
                    )
                return AuditVerification(
                    ok=True,
                    entries=0,
                    last_seq=-1,
                    last_hash=GENESIS_HASH,
                    anchor_verified=not require_anchor,
                )

            expected_seq = 0
            expected_prev = GENESIS_HASH
            last_hash = GENESIS_HASH
            count = 0

            with open(self.ledger_path, "r", encoding="utf-8") as fh:
                for line_no, raw in enumerate(fh, start=1):
                    stripped = raw.strip()
                    if not stripped:
                        continue
                    try:
                        rec = json.loads(stripped)
                    except json.JSONDecodeError as exc:
                        return AuditVerification(
                            ok=False,
                            entries=count,
                            last_seq=expected_seq - 1,
                            last_hash=last_hash,
                            anchor_verified=False,
                            error=f"CORRUPT_JSON at line {line_no}: {exc}",
                        )

                    if not isinstance(rec, dict):
                        return AuditVerification(
                            ok=False,
                            entries=count,
                            last_seq=expected_seq - 1,
                            last_hash=last_hash,
                            anchor_verified=False,
                            error=f"NON_OBJECT_JSON_LINE at line {line_no}: expected JSON object, got {type(rec).__name__}.",
                        )

                    seq = rec.get("seq")
                    prev_hash = rec.get("prev_hash")
                    entry_hash = rec.get("entry_hash")
                    if seq != expected_seq:
                        return AuditVerification(
                            ok=False,
                            entries=count,
                            last_seq=expected_seq - 1,
                            last_hash=last_hash,
                            anchor_verified=False,
                            error=f"SEQ_MISMATCH at line {line_no}: expected {expected_seq}, got {seq}",
                        )
                    if prev_hash != expected_prev:
                        return AuditVerification(
                            ok=False,
                            entries=count,
                            last_seq=expected_seq - 1,
                            last_hash=last_hash,
                            anchor_verified=False,
                            error=f"PREV_HASH_MISMATCH at line {line_no}",
                        )

                    body = {k: v for k, v in rec.items() if k != "entry_hash"}
                    computed = _compute_entry_hash(body)
                    if not isinstance(entry_hash, str) or not hmac.compare_digest(entry_hash, computed):
                        return AuditVerification(
                            ok=False,
                            entries=count,
                            last_seq=expected_seq - 1,
                            last_hash=last_hash,
                            anchor_verified=False,
                            error=f"ENTRY_HASH_MISMATCH at line {line_no}",
                        )

                    last_hash = entry_hash
                    expected_prev = entry_hash
                    expected_seq += 1
                    count += 1

            last_seq = expected_seq - 1
            if not self.anchor_path.exists():
                if require_anchor and count > 0:
                    return AuditVerification(
                        ok=False,
                        entries=count,
                        last_seq=last_seq,
                        last_hash=last_hash,
                        anchor_verified=False,
                        error="ANCHOR_MISSING: head .anchor file is missing.",
                    )
                if require_anchor and count == 0 and self.key_path.exists():
                    return AuditVerification(
                        ok=False,
                        entries=0,
                        last_seq=-1,
                        last_hash=GENESIS_HASH,
                        anchor_verified=False,
                        error="LEDGER_AND_ANCHOR_MISSING: empty ledger with missing anchor while key exists.",
                    )
                return AuditVerification(
                    ok=True,
                    entries=count,
                    last_seq=last_seq,
                    last_hash=last_hash,
                    anchor_verified=False,
                )

            try:
                anchor = json.loads(self.anchor_path.read_text(encoding="utf-8"))
                if not isinstance(anchor, dict):
                    raise ValueError("Anchor must be a JSON object.")
                a_seq = int(anchor["last_seq"])
                a_hash = str(anchor["last_entry_hash"])
                a_hmac = str(anchor["hmac_hex"])
            except Exception as exc:
                return AuditVerification(
                    ok=False,
                    entries=count,
                    last_seq=last_seq,
                    last_hash=last_hash,
                    anchor_verified=False,
                    error=f"ANCHOR_CORRUPT: {exc}",
                )

            expected_hmac = self._sign_anchor(a_seq, a_hash)
            if not hmac.compare_digest(a_hmac, expected_hmac):
                return AuditVerification(
                    ok=False,
                    entries=count,
                    last_seq=last_seq,
                    last_hash=last_hash,
                    anchor_verified=False,
                    error="ANCHOR_HMAC_INVALID: head anchor signature mismatch.",
                )

            if a_seq != last_seq or a_hash != last_hash:
                return AuditVerification(
                    ok=False,
                    entries=count,
                    last_seq=last_seq,
                    last_hash=last_hash,
                    anchor_verified=False,
                    error=(
                        f"TAIL_TRUNCATION_OR_HEAD_MISMATCH: ledger head "
                        f"(seq={last_seq}) != anchor (seq={a_seq})."
                    ),
                )

            return AuditVerification(
                ok=True,
                entries=count,
                last_seq=last_seq,
                last_hash=last_hash,
                anchor_verified=True,
            )
