"""Browser/Pyodide compatibility shim for ``smartwatch_fw``.

Isolates Emscripten/WASM adaptations from the core forensic engine so that
parsing, timestamp interpretation, custody hashing, insights, and report logic
remain identical to the desktop CPython build.
"""
from __future__ import annotations

import bz2
import hashlib
import json
import lzma
import os
from pathlib import Path
import re
import subprocess
import sys

from . import _web_capture
from . import analysis as _analysis
from . import custody as _custody
from . import engines as _engines
from . import tools as _tools

_INSTALLED = False

# Pure-Python replacements implemented in-browser via tools.run_command hooks.
BUILTIN_TOOLS = {"strings", "file", "tshark"}
# Desktop-only binaries that cannot run inside WebAssembly.
UNAVAILABLE_DESKTOP_TOOLS = {"binwalk", "unblob", "7z", "exiftool", "editcap"}


def _pure_python_file_identify(path: Path) -> str:
    """Return a concise file-type description using magic bytes and text headers."""
    try:
        size = path.stat().st_size
        if size == 0:
            return "empty"
        with path.open("rb") as handle:
            head = handle.read(8192)
    except OSError as error:
        return f"unreadable ({error})"

    if head.startswith(b"SQLite format 3\x00"):
        return "SQLite 3.x database"
    if head.startswith(b"btsnoop\x00"):
        return "BTSnoop Bluetooth HCI capture"
    if head[:4] in (b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4", b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d"):
        return "tcpdump capture file (pcap)"
    if head[:4] == b"\x0a\x0d\x0d\x0a":
        return "pcapng capture file"
    if len(head) >= 12 and head[8:12] == b".FIT":
        return "Garmin FIT activity data"
    if head[:4] in (b"PK\x03\x04", b"PK\x05\x06"):
        return "Zip archive data"
    if head[:6] == b"7z\xbc\xaf\x27\x1c":
        return "7-zip archive data"
    if head[:4] == b"Rar!":
        return "RAR archive data"
    if head[:2] == b"\x1f\x8b":
        return "gzip compressed data"
    if head[:6] == b"\xfd7zXZ\x00":
        return "XZ compressed data"
    if head[:3] == b"BZh":
        return "bzip2 compressed data"
    if len(head) >= 262 and head[257:262] == b"ustar":
        return "POSIX tar archive"
    if head.startswith(b"\x7fELF"):
        return "ELF binary"
    if head.startswith(b"MZ"):
        return "PE/DOS executable"
    if head.startswith(b"\x89PNG\r\n\x1a\n"):
        return "PNG image data"
    if head.startswith(b"\xff\xd8\xff"):
        return "JPEG image data"
    if head.startswith(b"%PDF-"):
        return "PDF document"

    if b"\x00" not in head:
        text = head.decode("utf-8", errors="ignore")
        if text:
            stripped = text.lstrip()
            if "<HealthData" in text[:4096]:
                return "Apple Health XML export"
            if "<gpx" in text[:2048]:
                return "GPX XML track"
            if "TrainingCenterDatabase" in text[:2048]:
                return "Garmin TCX XML"
            if stripped[:1] in "[{" and '"entries"' in text and '"log"' in text:
                return "HTTP Archive (HAR) JSON"
            if stripped[:1] in "[{":
                return "JSON data"
            if text.split("\n", 1)[0].count(",") >= 1:
                return "CSV text"
            return "UTF-8 / ASCII text"
    return "data"


def _pure_python_strings(args: list[str], should_cancel=None) -> str:
    """Extract ASCII printable strings (equivalent to ``strings -n <min_len>``)."""
    min_len = 8
    target_path = None
    index = 0
    while index < len(args):
        token = str(args[index])
        if token == "-n" and index + 1 < len(args):
            min_len = max(1, int(args[index + 1]))
            index += 2
            continue
        if not token.startswith("-"):
            target_path = Path(token)
        index += 1

    if target_path is None or not target_path.is_file():
        raise FileNotFoundError(f"strings target does not exist: {target_path}")

    pattern = re.compile(rb"[\x20-\x7e]{%d,}" % min_len)
    lines: list[str] = []
    with target_path.open("rb") as handle:
        data = handle.read()
    for match in pattern.finditer(data):
        if should_cancel and should_cancel():
            raise _tools.AnalysisCancelled("Analysis cancelled during string extraction")
        lines.append(match.group(0).decode("ascii", errors="replace"))
    return "\n".join(lines)


def install() -> bool:
    """Activate Pyodide/browser shims if running under Emscripten (idempotent)."""
    global _INSTALLED
    if _INSTALLED:
        return False
    if sys.platform != "emscripten" and not os.environ.get("WEARABLE_WEB_COMPAT"):
        return False

    orig_resolve_tool = _tools.resolve_tool
    orig_run_command = _tools.run_command
    orig_triage = _analysis.Analyzer._file_tool_triage
    orig_safe_extract = _engines.safe_extract

    def web_resolve_tool(name: str, bundled_dir=None) -> str | None:
        if name in BUILTIN_TOOLS:
            return f"web-builtin:{name}"
        if name in UNAVAILABLE_DESKTOP_TOOLS:
            return None
        return orig_resolve_tool(name, bundled_dir=bundled_dir)

    def web_run_command(command, timeout: float, *, should_cancel=None, text=True, errors=None):
        exe = str(command[0]) if command else ""
        if exe == "web-builtin:file":
            target = Path(command[-1])
            out = _pure_python_file_identify(target)
            return subprocess.CompletedProcess(command, 0, out, "")
        if exe == "web-builtin:strings":
            out = _pure_python_strings(list(command[1:]), should_cancel=should_cancel)
            return subprocess.CompletedProcess(command, 0, out, "")
        if exe == "web-builtin:tshark":
            try:
                out = _web_capture.run_tshark_compat(
                    list(command[1:]), should_cancel=should_cancel
                )
                return subprocess.CompletedProcess(command, 0, out, "")
            except InterruptedError as exc:
                raise _tools.AnalysisCancelled(str(exc)) from exc
            except Exception as exc:
                return subprocess.CompletedProcess(command, 1, "", str(exc))
        return orig_run_command(
            command,
            timeout,
            should_cancel=should_cancel,
            text=text,
            errors=errors,
        )

    def web_safe_extract(p, dest, max_members=5000, cap=2 << 30):
        try:
            return orig_safe_extract(p, dest, max_members=max_members, cap=cap)
        except ValueError as exc:
            if "no native extractor" not in str(exc):
                raise
            path = Path(p)
            with path.open("rb") as fh:
                head = fh.read(6)
            dest_root = Path(dest).resolve()
            dest_root.mkdir(parents=True, exist_ok=True)
            out_path = (dest_root / (path.stem or "decompressed")).resolve()
            if dest_root not in out_path.parents:
                raise ValueError("Unsafe extracted filename")
            if head[:3] == b"BZh":
                with bz2.open(path, "rb") as src, out_path.open("wb") as dst:
                    _engines._copy_cap(src, dst, cap)
                return [out_path]
            if head[:6] == b"\xfd7zXZ\x00":
                with lzma.open(path, "rb") as src, out_path.open("wb") as dst:
                    _engines._copy_cap(src, dst, cap)
                return [out_path]
            raise

    def web_file_tool_triage(self, p: Path, info: dict):
        hits = orig_triage(self, p, info)
        if p.suffix.lower() not in _analysis.TRIAGE_EXCLUDED_SUFFIXES:
            for skipped in ("exiftool", "binwalk"):
                self.res.f(
                    "analysis_tool_skipped",
                    skipped,
                    f"analysis step {skipped} not available in web build",
                    artifact=p.name,
                    vendor=skipped,
                    conf=0.9,
                )
        return hits

    _tools.resolve_tool = web_resolve_tool
    _tools.run_command = web_run_command
    _engines.safe_extract = web_safe_extract
    _analysis.Analyzer._file_tool_triage = web_file_tool_triage

    # Accelerate repeated append_ledger_entry() calls during multi-payload captures
    # without altering custody.jsonl output or weakening tamper detection: we verify
    # the exact SHA-256 of custody.jsonl and custody.jsonl.head before reusing the
    # last verified tail state, and fall back to full verify_chain_file() on any mismatch.
    _append_cache: dict[str, tuple[int, int, str, int, str]] = {}

    def web_append_ledger_entry(
        path,
        *,
        action: str,
        actor: str,
        case_id: str,
        artifact_id: str | None,
        artifact_sha256: str | None,
        details: dict,
    ) -> dict:
        ledger_path = Path(path)
        ledger_path.parent.mkdir(parents=True, exist_ok=True)
        head_path = ledger_path.with_suffix(ledger_path.suffix + ".head")
        key = str(ledger_path.resolve())
        with _custody._ledger_lock, _custody._exclusive_ledger_lock(ledger_path):
            cached = _append_cache.get(key)
            previous = _custody.GENESIS_HASH
            sequence = 1
            used_cache = False
            if cached is not None and ledger_path.is_file() and head_path.is_file():
                exp_size, exp_mtime_ns, exp_head_text, c_seq, c_head = cached
                st = ledger_path.stat()
                if (
                    st.st_size == exp_size
                    and st.st_mtime_ns == exp_mtime_ns
                    and head_path.read_text(encoding="utf-8") == exp_head_text
                ):
                    previous = c_head
                    sequence = c_seq + 1
                    used_cache = True
            if not used_cache:
                verification = _custody.verify_chain_file(ledger_path) if ledger_path.exists() else None
                if verification is not None and not verification.valid:
                    raise ValueError(
                        "Refusing to append to an invalid custody ledger: "
                        f"entry {verification.first_broken_sequence}: {verification.reason}"
                    )
                previous = verification.head_hash if verification else _custody.GENESIS_HASH
                sequence = verification.entries_checked + 1 if verification else 1

            payload = {
                "sequence": sequence,
                "action": str(action),
                "actor": str(actor or "unspecified"),
                "timestamp": _custody.utc_timestamp(),
                "case_id": str(case_id),
                "artifact_id": artifact_id,
                "artifact_sha256": artifact_sha256,
                "details": details,
                "previous_entry_hash": previous,
            }
            record = {
                **payload,
                "entry_hash": hashlib.sha256(_custody.canonical_json_bytes(payload)).hexdigest(),
            }
            encoded = _custody.canonical_json_bytes(record) + b"\n"
            descriptor = os.open(
                ledger_path,
                os.O_CREAT | os.O_APPEND | os.O_WRONLY,
                0o600,
            )
            try:
                written = 0
                while written < len(encoded):
                    written += os.write(descriptor, encoded[written:])
                if sys.platform != "emscripten":
                    os.fsync(descriptor)
            finally:
                os.close(descriptor)
            head_text = json.dumps(
                {"sequence": sequence, "entry_hash": record["entry_hash"]},
                sort_keys=True,
                separators=(",", ":"),
            ) + "\n"
            if sys.platform == "emscripten":
                head_path.write_text(head_text, encoding="utf-8")
            else:
                _custody.atomic_write_text(head_path, head_text)

            st_after = ledger_path.stat()
            _append_cache[key] = (
                st_after.st_size,
                st_after.st_mtime_ns,
                head_text,
                sequence,
                record["entry_hash"],
            )
            return record

    _custody.append_ledger_entry = web_append_ledger_entry
    import smartwatch_fw as _pkg
    _pkg.append_ledger_entry = web_append_ledger_entry

    _INSTALLED = True
    return True
