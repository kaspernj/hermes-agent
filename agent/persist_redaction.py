"""Persist-boundary redaction for runtime-provisioned credentials (STOE-2420).

The session store (state.db) is a durable transcript replayed on session resume.
Values read from runtime-provisioned credential files (``$FORGEJO_TOKEN_FILE`` and
siblings, the git credential store, operator-declared config files) used to land
there verbatim whenever a tool result or the model echoed them, so a live token
survived in history long after the run that read it.

This module is the persist-path seam. It discovers the provisioned values for the
current profile, and exposes:

- ``redact_text_for_persist`` — the single redaction applied to every message text
  surface before it is bound into ``_INSERT_MESSAGE_SQL`` (and to the ``api_content``
  sidecar backfills). Each provisioned secret becomes an identity-preserving
  fingerprint marker ``<REDACTED-<LABEL>-fp<sha256[:8]>``; vault-registered values
  are scrubbed too, and credential-shaped patterns are masked under
  ``security.redact_secrets``.
- ``redact_tool_call_arguments`` / ``redact_content_tree`` — structure-aware wrappers
  for tool-call argument strings and multimodal content parts.
- ``fingerprints_for_path`` / ``credential_read_block_reason`` — the read-path guard
  payload for ``agent.file_safety``: a provisioned credential file reports presence
  and fingerprints, never the value.

Design constraints this honours:

- **Storage only.** The in-memory conversation and within-turn replay keep the live
  values (#43083: masking tool-call arguments mid-turn breaks credential-dependent
  commands). A resumed replay that meets a marker knows which credential it was and
  must reference it through path indirection.
- **The exact-value pass is unconditional** (same posture as the vault-value seam,
  ``agent.redact.register_vault_redaction_value``); the credential-shaped pattern pass
  additionally honours ``security.redact_secrets``.
- **The vault invariant extends to non-vault credentials**: discovered values are fed
  to the vault registry, so the model-facing surfaces that scrub vault secrets also
  scrub provisioned ones.
- **Discovery never raises and never caches stale values**: sources are re-signed
  (path + mtime_ns + size) on every use, so a file provisioned or rotated
  mid-process is picked up on the next message.
- Stdlib-only at import time: ``hermes_state_messages`` and ``agent.file_safety``
  import this, and both must stay import-light and cycle-free.
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import re
import threading
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import unquote_plus, urlsplit

logger = logging.getLogger(__name__)

_MARKER_TEMPLATE = "<REDACTED-{label}-fp{fingerprint}>"
# Below this length a "secret" is noise, and an 8-char floor keeps an exact-substring
# pass from masking common prose. Provisioned tokens and passwords are far longer.
_MIN_SECRET_LEN = 8
_GIT_CREDENTIALS_NAME = ".git-credentials"
_CONFIG_KEY_PATH = ("security", "provisioned_credential_files")
# Opaque token shapes a credential file (or one of its lines) may carry verbatim:
# base64/base64url/hex token bodies. Prose lines never fullmatch this.
_TOKEN_LINE_RE = re.compile(r"[A-Za-z0-9._~+/=-]{8,}")
# "Bearer <token>" / "Basic <token>" style header values: the secret is the inner token.
_AUTH_SCHEME_VALUE_RE = re.compile(r"^\s*(?:Bearer|Basic|Token)\s+(\S+)\s*$", re.IGNORECASE)
_ENV_LINE_RE = re.compile(r"^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)$")
# HTTP credential-header names: their values are credentials by definition, and the
# word-boundary keyword test deliberately rejects embedded forms ("Authorization"
# contains "auth" but fails the boundary check by design — the #6129 false-positive
# family), so JSON documents are matched against this set as well.
_CREDENTIAL_HEADER_KEYS = frozenset({
    "authorization", "proxy-authorization", "www-authenticate", "cookie", "set-cookie",
    "x-api-key", "api-key", "apikey", "x-auth-token", "auth-token",
})

_CACHE_LOCK = threading.Lock()
# home key -> {"sources": [(path, env_label)], "signature": tuple, "values": {value: (label, fp)}}
_CACHE: Dict[str, Dict[str, Any]] = {}
# Vault-registry feed happens once per home key (re-feeding per message would churn the
# bounded bucket's recency order for values that are already registered).
_FED_VAULT_LOCK = threading.Lock()
_FED_VAULT_HOME_KEYS: set = set()


def fingerprint(value: str) -> str:
    """Stable 8-hex identity of a credential value — the marker payload, never the value."""
    return hashlib.sha256(value.encode("utf-8", errors="replace")).hexdigest()[:8]


def _label(name: str) -> str:
    label = re.sub(r"[^A-Za-z0-9]+", "-", name).strip("-").upper()
    return label or "SECRET"


def marker(label: str, value: str) -> str:
    return _MARKER_TEMPLATE.format(label=_label(label), fingerprint=fingerprint(value))


def _key_is_secret_bearing(key: str) -> bool:
    """Word-boundary secret-keyword test, shared with agent.redact's assignment passes."""
    try:
        from agent.redact import _key_has_secret_keyword
        return bool(_key_has_secret_keyword(key))
    except Exception:
        return bool(re.search(
            r"(?:API_?KEY|KEY|TOKEN|SECRET|PASSWORD|PASSWD|PASS|PW|CREDENTIAL|AUTH)", key, re.IGNORECASE))


def _normalized_secret_value(raw: str) -> Optional[str]:
    """Strip quotes / ``export`` residue / auth-scheme prefixes so the registered value is
    the credential bytes themselves (a "Bearer <token>" header registers ``<token>``)."""
    value = raw.strip().strip("'\"")
    match = _AUTH_SCHEME_VALUE_RE.match(value)
    if match:
        value = match.group(1)
    return value or None


def _env_declared_credential_files() -> List[Tuple[str, Path]]:
    """(env-name-prefix label, path) for every ``*_FILE`` env var whose prefix carries a
    secret keyword and whose value is an existing regular file (``FORGEJO_TOKEN_FILE``)."""
    found: List[Tuple[str, Path]] = []
    for name, value in os.environ.items():
        if not name.endswith("_FILE") or not value:
            continue
        prefix = name[: -len("_FILE")]
        if not _key_is_secret_bearing(prefix):
            continue
        try:
            path = Path(value).expanduser()
        except (OSError, ValueError):
            continue
        if path.is_file():
            found.append((prefix, path))
    return found


def _config_credential_files() -> List[Path]:
    """Operator-declared provisioned credential files (``security.provisioned_credential_files``)."""
    try:
        from hermes_cli.config import cfg_get, read_raw_config_readonly
        entries = cfg_get(read_raw_config_readonly(), *_CONFIG_KEY_PATH, default=[])
    except Exception as exc:
        logger.debug("persist_redaction: config credential-file list unreadable: %s", exc)
        return []
    paths: List[Path] = []
    for entry in entries if isinstance(entries, list) else []:
        if not isinstance(entry, str) or not entry.strip():
            continue
        try:
            path = Path(entry.strip()).expanduser()
        except (OSError, ValueError):
            continue
        if path.is_file():
            paths.append(path)
    return paths


def _source_paths() -> List[Tuple[Path, Optional[str]]]:
    """Every provisioned credential source for the current profile: (path, env label or None)."""
    sources: List[Tuple[Path, Optional[str]]] = []
    seen: set = set()
    for env_label, path in _env_declared_credential_files():
        if path not in seen:
            seen.add(path)
            sources.append((path, env_label))
    for path in _config_credential_files():
        if path not in seen:
            seen.add(path)
            sources.append((path, None))
    home = _hermes_home()
    if home is not None:
        for candidate in (home / _GIT_CREDENTIALS_NAME, home.parent / _GIT_CREDENTIALS_NAME):
            if candidate.is_file() and candidate not in seen:
                seen.add(candidate)
                sources.append((candidate, None))
    return sources


def _hermes_home() -> Optional[Path]:
    try:
        from hermes_constants import get_hermes_home
        return get_hermes_home()
    except Exception:
        return None


def _home_key() -> str:
    try:
        from hermes_constants import hermes_home_key
        return str(hermes_home_key())
    except Exception:
        home = _hermes_home()
        return str(home) if home is not None else "default"


def _git_credential_values(raw: str) -> List[str]:
    """Password components of git credential-store lines (``scheme://user:pass@host``)."""
    values: List[str] = []
    for line in raw.splitlines():
        line = line.strip()
        if "://" not in line:
            continue
        try:
            password = urlsplit(line).password
        except ValueError:
            continue
        if password:
            values.append(password)
            decoded = unquote_plus(password)
            if decoded != password:
                values.append(decoded)
    return values


def _key_is_credential(key: str) -> bool:
    """JSON document key test: secret-bearing keywords OR credential header names."""
    normalized = re.sub(r"[^a-z0-9]+", "-", key.lower()).strip("-")
    return normalized in _CREDENTIAL_HEADER_KEYS or _key_is_secret_bearing(key)


def _json_secret_values(raw: str) -> List[Tuple[str, str]]:
    """String values under secret-named keys of a JSON document (mcpServers headers,
    auth configs). The key carries the credential meaning, so no shape gate applies."""
    try:
        data = json.loads(raw)
    except ValueError:
        return []
    found: List[Tuple[str, str]] = []

    def walk(node: Any) -> None:
        if isinstance(node, dict):
            for key, value in node.items():
                if isinstance(value, str) and _key_is_credential(str(key)):
                    normalized = _normalized_secret_value(value)
                    if normalized:
                        found.append((str(key), normalized))
                else:
                    walk(value)
        elif isinstance(node, list):
            for item in node:
                walk(item)

    walk(data)
    return found


def _env_file_values(raw: str) -> List[Tuple[str, str]]:
    """``KEY=VALUE`` lines of an env-style credential file, secret-named keys only
    (``credentials.env`` style)."""
    found: List[Tuple[str, str]] = []
    for line in raw.splitlines():
        match = _ENV_LINE_RE.match(line)
        if not match:
            continue
        key, value = match.group(1), _normalized_secret_value(match.group(2))
        if value and _key_is_secret_bearing(key):
            found.append((key, value))
    return found


def _whole_file_values(raw: str, label: str) -> List[Tuple[str, str]]:
    """Single-token credential files (``.forgejo-token``) and opaque-token lines of
    multi-line ones; prose never fullmatches the token charset."""
    stripped = raw.strip()
    if "\n" not in stripped and _TOKEN_LINE_RE.fullmatch(stripped):
        return [(label, stripped)]
    values: List[Tuple[str, str]] = []
    for line in raw.splitlines():
        line = line.strip()
        if _TOKEN_LINE_RE.fullmatch(line):
            values.append((label, line))
    return values


def _extract_file_values(path: Path, env_label: Optional[str]) -> List[Tuple[str, str]]:
    """(label, value) pairs found in one provisioned credential file. Never raises."""
    try:
        raw = path.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        logger.debug("persist_redaction: unreadable credential file %s: %s", path, exc)
        return []
    base_label = env_label or _label(path.name)
    if path.name == _GIT_CREDENTIALS_NAME:
        return [(base_label, value) for value in _git_credential_values(raw)]
    found = _json_secret_values(raw) or _env_file_values(raw)
    if found:
        return found
    return _whole_file_values(raw, base_label)


def _extract_all(sources: List[Tuple[Path, Optional[str]]]) -> Dict[str, Tuple[str, str]]:
    values: Dict[str, Tuple[str, str]] = {}
    for path, env_label in sources:
        for label, value in _extract_file_values(path, env_label):
            if isinstance(value, str) and len(value) >= _MIN_SECRET_LEN:
                values[value] = (_label(label), fingerprint(value))
    return values


def _signature(sources: List[Tuple[Path, Optional[str]]]) -> tuple:
    signature = []
    for path, _ in sources:
        try:
            stat = path.stat()
            signature.append((str(path), stat.st_mtime_ns, stat.st_size))
        except OSError:
            signature.append((str(path), None, None))
    return tuple(signature)


def _provisioned_registry() -> Dict[str, Tuple[str, str]]:
    """value -> (label, fingerprint) for every value in the current profile's provisioned
    credential files. Re-signed on every call: a file provisioned or rotated mid-process
    is picked up on the next message, and unchanged sources cost a handful of stats."""
    home_key = _home_key()
    sources = _source_paths()
    signature = _signature(sources)
    with _CACHE_LOCK:
        cached = _CACHE.get(home_key)
        if cached is not None and cached["signature"] == signature:
            return cached["values"]
    values = _extract_all(sources)
    with _CACHE_LOCK:
        _CACHE[home_key] = {"sources": sources, "signature": signature, "values": values}
    _feed_vault_registry(values)
    return values


def _feed_vault_registry(values: Dict[str, Tuple[str, str]]) -> None:
    """Vault invariant for non-vault credentials: provisioned values get the same
    model-facing scrub treatment browser_vault_fill values get."""
    try:
        home_key = _home_key()
        with _FED_VAULT_LOCK:
            if home_key in _FED_VAULT_HOME_KEYS:
                return
            _FED_VAULT_HOME_KEYS.add(home_key)
        from agent.redact import register_vault_redaction_value
        for value in values:
            register_vault_redaction_value(value)
    except Exception as exc:
        logger.debug("persist_redaction: vault registry feed skipped: %s", exc)


def clear_provisioned_credential_cache() -> None:
    """Drop the discovery cache (profile teardown / tests)."""
    with _CACHE_LOCK:
        _CACHE.clear()
    with _FED_VAULT_LOCK:
        _FED_VAULT_HOME_KEYS.clear()


def provisioned_registry() -> Dict[str, Tuple[str, str]]:
    """Public accessor for the current profile's provisioned credential value map."""
    return _provisioned_registry()


def redact_provisioned_values(text: str,
        values: Optional[Dict[str, Tuple[str, str]]] = None) -> str:
    """Exact-substring scrub of every provisioned credential value with fingerprint
    markers. Longest first so a substring never shadows its superstring. Unconditional."""
    if not isinstance(text, str) or not text:
        return text
    registry = values if values is not None else provisioned_registry()
    for value in sorted(registry, key=len, reverse=True):
        if value in text:
            label, fp = registry[value]
            text = text.replace(value, _MARKER_TEMPLATE.format(label=label, fingerprint=fp))
    return text


def redact_text_for_persist(text: str) -> str:
    """The persist-boundary redaction (STOE-2420): provisioned and vault secret values
    become fingerprint markers (unconditional, same posture as the vault seam), then
    credential-shaped patterns are masked under ``security.redact_secrets``. Storage
    boundary only — never applied to the in-memory conversation (#43083)."""
    if not isinstance(text, str) or not text:
        return text
    text = redact_provisioned_values(text)
    try:
        from agent.redact import _redact_enabled, redact_registered_vault_values, redact_sensitive_text
        text = redact_registered_vault_values(text)
        if _redact_enabled():
            text = redact_sensitive_text(text)
    except Exception as exc:
        logger.debug("persist_redaction: vault/pattern pass skipped: %s", exc)
    return text


def redact_tool_call_arguments(tool_calls: Any) -> Any:
    """Storage-boundary redaction of tool-call argument strings. Returns a COPY: the
    caller's live structure keeps the original bytes, so within-turn replay of
    credential-dependent commands is untouched (#43083). Handles both the nested
    ``function.arguments`` shape and flat ``arguments`` entries."""
    if not isinstance(tool_calls, list):
        return tool_calls
    redacted: List[Any] = []
    for entry in tool_calls:
        if isinstance(entry, dict):
            entry = dict(entry)
            function = entry.get("function")
            if isinstance(function, dict) and isinstance(function.get("arguments"), str):
                entry["function"] = dict(function)
                entry["function"]["arguments"] = redact_text_for_persist(function["arguments"])
            elif isinstance(entry.get("arguments"), str):
                entry["arguments"] = redact_text_for_persist(entry["arguments"])
        redacted.append(entry)
    return redacted


def redact_content_tree(value: Any) -> Any:
    """Deep persist-boundary redaction for structured (list/dict, multimodal) message
    content: every string leaf passes the seam. The exact-value pass cannot
    false-positive beyond the secrets themselves."""
    if isinstance(value, str):
        return redact_text_for_persist(value)
    if isinstance(value, list):
        return [redact_content_tree(item) for item in value]
    if isinstance(value, dict):
        return {key: redact_content_tree(item) for key, item in value.items()}
    return value


def fingerprints_for_path(resolved_path: Any) -> Optional[List[str]]:
    """Fingerprints of the credential values held by *resolved_path*, when that path is a
    provisioned credential source. ``None`` when the path is not provisioned. Re-reads the
    one file (the read guard is not a hot path) so rotation is always current."""
    try:
        target = Path(resolved_path).expanduser().resolve()
    except (OSError, ValueError):
        return None
    fingerprints: List[str] = []
    try:
        sources = _source_paths()
    except Exception:
        return None
    for path, env_label in sources:
        try:
            if path.expanduser().resolve() != target:
                continue
        except (OSError, ValueError):
            continue
        for _label, value in _extract_file_values(path, env_label):
            if isinstance(value, str) and len(value) >= _MIN_SECRET_LEN:
                fingerprints.append(fingerprint(value))
    return fingerprints or None


def credential_read_block_reason(resolved_path: Any) -> Optional[str]:
    """file_safety read-guard payload for provisioned credential files: presence and
    fingerprints, never the value. ``None`` when the path is not provisioned. Never
    raises — the guard stays defense-in-depth, not a hard boundary."""
    try:
        fingerprints = fingerprints_for_path(resolved_path)
    except Exception:
        return None
    if not fingerprints:
        return None
    shown = ", ".join(f"fp{fp}" for fp in fingerprints[:4])
    more = f" (+{len(fingerprints) - 4} more)" if len(fingerprints) > 4 else ""
    return (f"is a provisioned runtime credential file (present; {shown}{more}). "
            f"Direct reads of its value are blocked and any copy that reaches the "
            f"transcript is redacted at the persist seam; reference the credential "
            f"through path indirection instead of reading it.")