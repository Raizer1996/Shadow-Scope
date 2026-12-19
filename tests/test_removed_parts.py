"""What batch 6 of the 2026-12 usage review removed stays removed, and fails loudly.

Removed: the ``analyze`` command with its three sandbox upload modules, the
``tag`` and ``workspaces`` commands, ``--workspace`` / ``SHADOWSCOPE_WORKSPACE``,
the interactive menu and the start-up banner (which also opened a network
connection on every command).
"""

from __future__ import annotations

import importlib
import socket
import sys

import pytest

from ioc_tool.core import database, ratelimit
from ioc_tool.ui import cli


@pytest.fixture
def _isolated_data_dir(monkeypatch, tmp_path):
    monkeypatch.setattr(database, "DATA_DIR", str(tmp_path))
    monkeypatch.setattr(database, "DB_PATH", str(tmp_path / "ioc.db"))
    monkeypatch.delenv("SHADOWSCOPE_WORKSPACE", raising=False)
    return tmp_path


def _commands() -> set[str]:
    parser = cli.build_parser()
    action = next(a for a in parser._actions if a.dest == "command")
    return set(action.choices)


def test_removed_commands_are_not_registered():
    commands = _commands()
    assert not commands & {"analyze", "tag", "workspaces"}
    # The ones people use are still there.
    assert {"enrich", "show", "cases", "watch", "history", "cache", "serve"} <= commands


@pytest.mark.parametrize("argv", [
    ["analyze", "sample.bin"],
    ["tag", "evil.example.com", "--case", "campaign-x"],
    ["workspaces"],
    ["--workspace", "client-a", "enrich", "evil.example.com"],
])
def test_removed_commands_and_flag_are_refused(argv, capsys):
    with pytest.raises(SystemExit) as exit_info:
        cli.build_parser().parse_args(argv)
    assert exit_info.value.code == 2
    capsys.readouterr()


@pytest.mark.parametrize("name", ["filescan_io", "hybrid_analysis", "joe_sandbox"])
def test_sandbox_upload_modules_are_gone(name):
    with pytest.raises(ImportError):
        importlib.import_module(f"ioc_tool.modules.{name}")
    assert name not in ratelimit._DEFAULT_BUCKETS


def test_banner_module_is_gone():
    with pytest.raises(ImportError):
        importlib.import_module("ioc_tool.ui.banner")


def test_no_arguments_prints_help_and_touches_nothing(monkeypatch, capsys, _isolated_data_dir):
    """No menu, no banner: no prompt, no network connection, no database file."""
    def no_network(*args, **kwargs):
        raise AssertionError("the CLI opened a network connection just to start")

    monkeypatch.setattr(socket, "create_connection", no_network)
    monkeypatch.setattr("builtins.input", lambda *a: pytest.fail("the CLI asked for input"))
    monkeypatch.setattr(sys, "argv", ["shadowscope"])
    cli.main()
    out = capsys.readouterr().out
    assert "usage: shadowscope" in out and "enrich" in out
    assert not (_isolated_data_dir / "ioc.db").exists()


def test_a_command_starts_without_a_network_check(monkeypatch, capsys, _isolated_data_dir):
    """`cache stats` is local: with the banner gone it must not connect anywhere."""
    def no_network(*args, **kwargs):
        raise AssertionError("a local command opened a network connection")

    monkeypatch.setattr(socket, "create_connection", no_network)
    monkeypatch.setattr(sys, "argv", ["shadowscope", "cache", "stats"])
    cli.main()
    capsys.readouterr()


def test_workspace_variable_unset_is_no_problem(_isolated_data_dir):
    assert database.removed_workspace_problem() is None


def test_workspace_variable_is_reported_with_where_the_data_is(monkeypatch, _isolated_data_dir):
    old = _isolated_data_dir / "ioc-client-a.db"
    old.write_bytes(b"old workspace")
    monkeypatch.setenv("SHADOWSCOPE_WORKSPACE", "client-a")
    problem = database.removed_workspace_problem()
    assert problem and "client-a" in problem and str(old) in problem
    assert "not touched" in problem and "SHADOWSCOPE_HOME" in problem
    assert old.read_bytes() == b"old workspace"


def test_workspace_variable_without_a_file_says_so(monkeypatch, _isolated_data_dir):
    monkeypatch.setenv("SHADOWSCOPE_WORKSPACE", "never-used")
    assert "No file for it exists" in database.removed_workspace_problem()


def test_cli_refuses_to_run_with_the_workspace_variable(monkeypatch, capsys, _isolated_data_dir):
    """Silently using the default database would mix two sets of lookups."""
    monkeypatch.setenv("SHADOWSCOPE_WORKSPACE", "client-a")
    monkeypatch.setattr(sys, "argv", ["shadowscope", "cache", "stats"])
    with pytest.raises(SystemExit) as exit_info:
        cli.main()
    assert exit_info.value.code == 2
    assert "named workspaces were removed" in capsys.readouterr().err.replace("\n", " ")
    assert not (_isolated_data_dir / "ioc.db").exists()      # nothing was created or written


def test_mcp_server_refuses_to_start_with_the_workspace_variable(monkeypatch, capsys, _isolated_data_dir):
    pytest.importorskip("mcp", reason="MCP extra not installed")
    from ioc_tool import mcp_server

    monkeypatch.setattr(mcp_server.envfile, "load", lambda: [])
    monkeypatch.setattr(mcp_server.paths, "ensure_data_dir", lambda: None)
    monkeypatch.setenv("SHADOWSCOPE_WORKSPACE", "client-a")
    with pytest.raises(SystemExit) as exit_info:
        mcp_server._bootstrap()
    assert exit_info.value.code == 2
    assert "named workspaces were removed" in capsys.readouterr().err
    assert not (_isolated_data_dir / "ioc.db").exists()


def test_sources_endpoint_no_longer_lists_sandboxes(monkeypatch):
    from ioc_tool.web import api

    listed = api.list_sources()
    assert not set(listed) & {"hybrid_analysis", "joe_sandbox", "filescan_io"}
    assert {"virustotal", "abuseipdb", "tor", "whois"} <= set(listed)
