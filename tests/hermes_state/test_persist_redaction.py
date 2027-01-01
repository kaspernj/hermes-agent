"""Persist-boundary redaction for provisioned credentials (STOE-2420).

Behavior contracts: every message text surface state.db persists carries fingerprint
markers instead of live provisioned credential values; the live in-memory message
dict keeps its bytes (within-turn replay invariant, #43083); the api_content sidecar
backfills redact too; discovered values also join the vault-registry scrub; and the
file-safety read guard reports presence + fingerprint instead of the value.
"""

import hashlib
import json
import sqlite3

import pytest

from agent.file_safety import get_read_block_error
from agent.persist_redaction import (
    clear_provisioned_credential_cache,
    fingerprint,
    marker,
    redact_text_for_persist,
)
from hermes_constants import get_hermes_home
from hermes_state import SessionDB

# Obviously-fake opaque provisioned token (no known vendor prefix, token charset).
FAKE_TOKEN = "Xk9vT2mQ4pL7nR5wZ8yB3cD6fG0hJ1aU"
FAKE_MARKER = f"<REDACTED-FORGEJO-TOKEN-fp{fingerprint(FAKE_TOKEN)}>"


@pytest.fixture(autouse=True)
def _clean_discovery():
    clear_provisioned_credential_cache()
    yield
    clear_provisioned_credential_cache()


@pytest.fixture()
def token_file(tmp_path, monkeypatch):
    """A provisioned single-token credential file, declared via the env var."""
    path = tmp_path / "provisioned-token"
    path.write_text(FAKE_TOKEN + "\n", encoding="utf-8")
    monkeypatch.setenv("FORGEJO_TOKEN_FILE", str(path))
    return path


@pytest.fixture()
def db(tmp_path):
    d = SessionDB(db_path=tmp_path / "state.db")
    d.create_session("sess-persist-redaction", source="cli")
    yield d
    d.close()


def _rows(tmp_path):
    conn = sqlite3.connect(str(tmp_path / "state.db"))
    conn.row_factory = sqlite3.Row
    try:
        return [dict(row) for row in conn.execute(
            "SELECT role, content, tool_calls, api_content FROM messages "
            "WHERE session_id = 'sess-persist-redaction' ORDER BY id").fetchall()]
    finally:
        conn.close()


def _tool_calls_with(token):
    return [{"id": "call_1", "call_id": "call_1", "type": "function",
             "function": {"name": "terminal",
                          "arguments": json.dumps({"command": f"git clone https://axel:{token}@host/x.git"})}}]


class TestPersistSeam:
    def test_tool_result_content_is_fingerprinted_in_state_db(self, db, tmp_path, token_file):
        db.append_message("sess-persist-redaction", "tool",
            content=f"origin\thttps://axel:{FAKE_TOKEN}@forgejo.example/repo.git (fetch)",
            tool_name="terminal", tool_call_id="call_1")
        row = _rows(tmp_path)[0]
        assert FAKE_MARKER in row["content"]
        assert FAKE_TOKEN not in row["content"]

    def test_assistant_content_and_tool_call_arguments_redacted_live_dict_keeps_bytes(
            self, db, tmp_path, token_file):
        msg = {"role": "assistant", "content": f"the remote is https://axel:{FAKE_TOKEN}@host",
               "tool_calls": _tool_calls_with(FAKE_TOKEN), "finish_reason": "tool_calls"}
        db.append_message("sess-persist-redaction", "assistant",
            content=msg["content"], tool_calls=msg["tool_calls"], finish_reason="tool_calls")
        row = _rows(tmp_path)[0]
        assert FAKE_MARKER in row["content"]
        assert FAKE_TOKEN not in row["content"]
        assert FAKE_MARKER in row["tool_calls"]
        assert FAKE_TOKEN not in row["tool_calls"]
        # Storage only: the caller's live structure keeps the original bytes (#43083).
        assert FAKE_TOKEN in msg["content"]
        assert FAKE_TOKEN in msg["tool_calls"][0]["function"]["arguments"]

    def test_batch_path_redacts_too(self, db, tmp_path, token_file):
        db.append_messages_batch("sess-persist-redaction", [
            {"role": "user", "content": f"use token {FAKE_TOKEN} now"},
            {"role": "tool", "content": f"ghp_{FAKE_TOKEN[:12]} echo", "tool_name": "terminal"},
        ])
        for row in _rows(tmp_path):
            assert FAKE_TOKEN not in (row["content"] or "")
        assert FAKE_MARKER in _rows(tmp_path)[0]["content"]

    def test_structured_content_parts_are_redacted(self, db, tmp_path, token_file):
        db.append_message("sess-persist-redaction", "user",
            content=[{"type": "text", "text": f"see {FAKE_TOKEN}"}, {"type": "image", "url": "x"}])
        row = _rows(tmp_path)[0]
        assert FAKE_MARKER in row["content"]
        assert FAKE_TOKEN not in row["content"]

    def test_reasoning_fields_are_redacted(self, db, tmp_path, token_file):
        db.append_message("sess-persist-redaction", "assistant",
            content="thinking", reasoning=f"the token is {FAKE_TOKEN}",
            reasoning_content=f"again {FAKE_TOKEN}", finish_reason="stop")
        conn = sqlite3.connect(str(tmp_path / "state.db"))
        conn.row_factory = sqlite3.Row
        try:
            row = dict(conn.execute(
                "SELECT reasoning, reasoning_content FROM messages "
                "WHERE session_id = 'sess-persist-redaction'").fetchone())
        finally:
            conn.close()
        assert FAKE_TOKEN not in (row["reasoning"] or "") + (row["reasoning_content"] or "")
        assert FAKE_MARKER in row["reasoning"]

    def test_api_content_sidecar_backfills_are_redacted(self, db, tmp_path, token_file):
        row_id = db.append_message("sess-persist-redaction", "user", content="compose the prompt")
        db.set_message_api_content("sess-persist-redaction", row_id, "compose the prompt",
            f"system context carries {FAKE_TOKEN}")
        assert FAKE_MARKER in _rows(tmp_path)[0]["api_content"]
        assert FAKE_TOKEN not in _rows(tmp_path)[0]["api_content"]

        row_id = db.append_message("sess-persist-redaction", "user", content="second prompt")
        db.set_latest_user_api_content("sess-persist-redaction", "second prompt",
            f"other context carries {FAKE_TOKEN}")
        assert all(FAKE_TOKEN not in (row["api_content"] or "") for row in _rows(tmp_path))


class TestProvisionedDiscovery:
    def test_git_credentials_password_extracted(self, db, tmp_path, monkeypatch):
        creds = get_hermes_home() / ".git-credentials"
        creds.write_text(f"https://axel:{FAKE_TOKEN}@forgejo.example/diestoeckels/x.git\n", encoding="utf-8")
        db.append_message("sess-persist-redaction", "tool", content=f"remote: {FAKE_TOKEN}",
            tool_name="terminal", tool_call_id="c")
        row = _rows(tmp_path)[0]
        assert f"<REDACTED-GIT-CREDENTIALS-fp{fingerprint(FAKE_TOKEN)}>" in row["content"]
        assert FAKE_TOKEN not in row["content"]

    def test_env_style_file_registers_secret_key_values_only(self, tmp_path, monkeypatch):
        creds = tmp_path / "credentials.env"
        creds.write_text(f"AGENT_DB_PASSWORD=S3cretValuable9x\nOTHER_SETTING=notasecretvalue\n", encoding="utf-8")
        monkeypatch.setenv("DB_CREDENTIAL_FILE", str(creds))
        redacted = redact_text_for_persist(f"pw=S3cretValuable9x note=notasecretvalue")
        assert f"<REDACTED-AGENT-DB-PASSWORD-fp{fingerprint('S3cretValuable9x')}>" in redacted
        assert "notasecretvalue" in redacted  # non-secret key stays untouched

    def test_json_mcp_header_registers_inner_token(self, tmp_path, monkeypatch):
        settings = tmp_path / "mcp-settings.json"
        settings.write_text(json.dumps(
            {"mcpServers": {"awesome_tasks": {"headers": {"Authorization": f"Bearer {FAKE_TOKEN}"}}}}),
            encoding="utf-8")
        monkeypatch.setenv("MCP_CREDENTIAL_FILE", str(settings))
        redacted = redact_text_for_persist(f"curl -H 'Authorization: Bearer {FAKE_TOKEN}'")
        assert FAKE_MARKER.replace("FORGEJO-TOKEN", "AUTHORIZATION") in redacted
        assert FAKE_TOKEN not in redacted

    def test_rotation_mid_process_is_picked_up(self, tmp_path, monkeypatch):
        path = tmp_path / "rotating-token"
        old_value = "Rot4teM3OldValue0000000000001"
        new_value = "Rot4teM3NewValue11111111111129"  # different size: the re-sign always trips
        path.write_text(old_value + "\n", encoding="utf-8")
        monkeypatch.setenv("ROTATING_TOKEN_FILE", str(path))
        assert f"<REDACTED-ROTATING-TOKEN-fp{fingerprint(old_value)}>" in redact_text_for_persist(old_value)
        path.write_text(new_value + "\n", encoding="utf-8")  # same length, new bytes -> re-sign picks it up
        assert f"<REDACTED-ROTATING-TOKEN-fp{fingerprint(new_value)}>" in redact_text_for_persist(new_value)

    def test_discovered_values_join_the_vault_scrub(self, db, tmp_path, token_file):
        # Vault invariant for non-vault credentials: a browser-style surface that scrubs
        # registered vault values now scrubs the provisioned value too.
        from agent.redact import redact_registered_vault_values
        assert FAKE_MARKER in redact_text_for_persist(FAKE_TOKEN)  # persist seam
        assert FAKE_TOKEN not in redact_registered_vault_values(
            f"page shows {FAKE_TOKEN}")  # discovery fed the vault registry

    def test_pattern_pass_honours_toggle_exact_pass_is_unconditional(self, tmp_path, monkeypatch, token_file):
        import agent.redact as redact_module
        ghp = "ghp_A1b2C3d4E5f6G7h8I9j0"
        monkeypatch.setattr(redact_module, "_REDACT_ENABLED", False)
        redacted = redact_text_for_persist(f"{FAKE_TOKEN} and {ghp}")
        assert FAKE_MARKER in redacted  # exact-value pass is unconditional
        assert ghp in redacted  # pattern pass respects security.redact_secrets: false

    def test_marker_shape_and_fingerprint_stability(self):
        assert fingerprint(FAKE_TOKEN) == hashlib.sha256(FAKE_TOKEN.encode()).hexdigest()[:8]
        assert marker("FORGEJO_TOKEN", FAKE_TOKEN) == FAKE_MARKER


class TestReadGuard:
    def test_provisioned_file_reports_presence_and_fingerprint_not_value(self, tmp_path, token_file):
        error = get_read_block_error(str(token_file))
        assert error is not None and error.startswith("Access denied:")
        assert "provisioned runtime credential file" in error
        assert f"fp{fingerprint(FAKE_TOKEN)}" in error
        assert FAKE_TOKEN not in error

    def test_ordinary_file_is_not_blocked(self, tmp_path, token_file):
        plain = tmp_path / "notes.txt"
        plain.write_text("nothing secret here\n", encoding="utf-8")
        assert get_read_block_error(str(plain)) is None

    def test_guard_fails_open_when_the_seam_errors(self, tmp_path, monkeypatch, token_file):
        monkeypatch.setattr("agent.persist_redaction.credential_read_block_reason",
            lambda path: (_ for _ in ()).throw(RuntimeError("boom")))
        # Fail-open: a seam error must not crash the guard nor block the read.
        assert get_read_block_error(str(token_file)) is None