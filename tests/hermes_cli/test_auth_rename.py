"""`hermes auth rename`: relabel one pooled credential without touching its secrets (#115558)."""
from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace

import pytest

from agent.credential_pool import PooledCredential, load_pool, write_credential_pool
from hermes_cli import auth as auth_mod, auth_commands
from hermes_cli.auth import _auth_file_path, _load_auth_store, _save_auth_store, read_credential_pool

PROVIDER = "openai-codex"


def _row(id_: str, label: str, priority: int = 0, source: str = "manual:device_code") -> dict:
    return {"id": id_, "label": label, "auth_type": "oauth", "priority": priority, "source": source,
            "access_token": f"access-{id_}", "refresh_token": f"refresh-{id_}"}


def _seed(*rows: dict) -> None:
    write_credential_pool(PROVIDER, [PooledCredential.from_dict(PROVIDER, r).to_dict() for r in rows])


def _rename(target: str, new_label, *, provider: str = PROVIDER) -> None:
    handler = getattr(auth_commands, "auth_rename_command", None)
    if handler is None:
        pytest.fail("auth rename is not implemented")
    handler(SimpleNamespace(provider=provider, target=target, new_label=new_label))


def _disk_rows() -> dict[str, dict]:
    return {row["id"]: row for row in read_credential_pool(PROVIDER)}


@pytest.mark.parametrize("target", ["2", "bbb222", "codex-2", "CODEX-2"])
def test_rename_changes_only_the_label_of_the_targeted_entry(target):
    _seed(_row("aaa111", "codex-1"), _row("bbb222", "codex-2", priority=1))
    before = _disk_rows()

    _rename(target, "  work seat  ")

    after = _disk_rows()
    assert after["bbb222"] == {**before["bbb222"], "label": "work seat"}
    assert after["aaa111"] == before["aaa111"]
    assert [e.label for e in load_pool(PROVIDER).entries()] == ["codex-1", "work seat"]


def test_rename_keeps_a_token_another_process_rotated_meanwhile(monkeypatch):
    _seed(_row("aaa111", "codex-1"))

    def load_then_rotate(provider):
        pool = load_pool(provider)
        with auth_mod._auth_store_lock():
            store = _load_auth_store()
            store["credential_pool"][PROVIDER][0].update(access_token="access-rotated", refresh_token="refresh-rotated")
            _save_auth_store(store)
        return pool

    monkeypatch.setattr(auth_commands, "load_pool", load_then_rotate)
    _rename("aaa111", "work")

    row = _disk_rows()["aaa111"]
    assert (row["label"], row["access_token"], row["refresh_token"]) == (
        "work", "access-rotated", "refresh-rotated")


def test_rename_rechecks_conflicts_after_loading_the_pool(monkeypatch):
    _seed(_row("aaa111", "codex-1"))

    def load_then_add(provider):
        pool = load_pool(provider)
        _seed(_row("aaa111", "codex-1"), _row("bbb222", "WORK", priority=1))
        return pool

    monkeypatch.setattr(auth_commands, "load_pool", load_then_add)
    with pytest.raises(SystemExit, match="would be ambiguous"):
        _rename("aaa111", "work")

    assert _disk_rows()["aaa111"]["label"] == "codex-1"


@pytest.mark.parametrize("bad_label", [
    None, "", "   ", "line\nbreak", "trailing\n", "nul\x00", "ansi\x1b[31m", "bidi\u202eflip", "zero\u200bwidth",
    "2", " 7 ", "x" * 129,
    "codex-2", "Codex-2", "bbb222",  # would make another entry's label or id ambiguous
])
def test_rejected_label_leaves_the_store_byte_for_byte(bad_label):
    _seed(_row("aaa111", "codex-1"), _row("bbb222", "codex-2", priority=1))
    before = _auth_file_path().read_bytes()

    with pytest.raises(SystemExit):
        _rename("1", bad_label)

    assert _auth_file_path().read_bytes() == before


def test_same_label_is_a_no_op_without_a_write(capsys):
    _seed(_row("aaa111", "codex-1"))
    before = _auth_file_path().read_bytes()

    _rename("1", "codex-1")

    assert _auth_file_path().read_bytes() == before
    assert "nothing to change" in capsys.readouterr().out


def test_unknown_target_exits_without_writing():
    _seed(_row("aaa111", "codex-1"))
    before = _auth_file_path().read_bytes()

    with pytest.raises(SystemExit, match="No credential"):
        _rename("nope", "work")

    assert _auth_file_path().read_bytes() == before


def test_old_label_with_control_characters_is_echoed_escaped(capsys):
    _seed(_row("aaa111", "evil\x1b]0;pwned\x07"))

    _rename("1", "clean")

    out = capsys.readouterr().out
    assert "\x1b" not in out and "\\x1b" in out and '"clean"' in out


def _write_login(provider: str, label: str | None) -> None:
    store = _load_auth_store()
    tokens = {"access_token": "access-login", "refresh_token": "refresh-login"}
    state = {"tokens": tokens, "auth_mode": "chatgpt"} if provider == PROVIDER else tokens
    if label is not None:
        state["label"] = label
    store.setdefault("providers", {})[provider] = state
    _save_auth_store(store)


def _login_state(provider: str = PROVIDER) -> dict:
    return _load_auth_store()["providers"][provider]


@pytest.mark.parametrize("provider", [PROVIDER, "nous"])
@pytest.mark.parametrize(("stored", "expected"), [
    ("my-login", "renamed"),       # still the old label -> follows the rename
    (None, "renamed"),             # token-derived label -> the rename becomes the stored one
    ("hand-edited", "hand-edited"),  # diverged by the user -> left alone
])
def test_login_singleton_label_follows_a_device_code_rename(stored, expected, provider, monkeypatch):
    _write_login(provider, stored)
    pool = load_pool(provider)
    entry = next(e for e in pool.entries() if e.source == "device_code")
    if stored == "hand-edited":
        rows = read_credential_pool(provider)
        next(r for r in rows if r["id"] == entry.id)["label"] = "my-login"
        write_credential_pool(provider, rows)  # pool row and login now disagree
    before = _login_state(provider)
    published = []

    def record_save(store):
        path = _save_auth_store(store)
        row = next(r for r in read_credential_pool(provider) if r["id"] == entry.id)
        published.append((row["label"], _login_state(provider)["label"]))
        return path

    monkeypatch.setattr(auth_mod, "_save_auth_store", record_save)
    _rename(entry.id, "renamed", provider=provider)

    assert _login_state(provider) == {**before, "label": expected}
    assert published == [("renamed", expected)]


def test_independent_account_rename_never_touches_the_login_singleton():
    _write_login(PROVIDER, "shared-name")
    _seed(_row("aaa111", "other-account"))
    before = _login_state()

    _rename("aaa111", "renamed")

    assert _login_state() == before


def test_rename_prefers_exact_stored_alias_pool():
    _seed(_row("aaa111", "canonical"))
    write_credential_pool("codex", [_row("bbb222", "from-alias")])

    _rename("1", "changed", provider="CODEX")

    assert _disk_rows()["aaa111"]["label"] == "canonical"
    assert read_credential_pool("codex")[0]["label"] == "changed"


def test_rename_inherited_credential_requires_the_default_profile(tmp_path, monkeypatch):
    default = tmp_path / ".hermes"
    profile = default / "profiles" / "work"
    profile.mkdir(parents=True)
    monkeypatch.setattr(Path, "home", lambda: tmp_path)
    monkeypatch.setenv("HERMES_HOME", str(profile))
    default_store = default / "auth.json"
    _save_auth_store({"credential_pool": {PROVIDER: [_row("aaa111", "default-seat")]}}, default_store)
    before = default_store.read_bytes()

    with pytest.raises(SystemExit, match="inherited from the default profile"):
        _rename("aaa111", "work-seat")

    assert default_store.read_bytes() == before
    assert not _auth_file_path().exists()
