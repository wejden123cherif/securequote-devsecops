"""Default isolation for every test, including direct local Pytest execution."""

import builtins
import io
import inspect
import os
from pathlib import Path
import socket
import subprocess
import urllib.request

import httpx
import pytest

from scripts import ci_checks, evidence, image_delivery, security_notifications


@pytest.fixture(autouse=True)
def isolated_execution(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # Keep read access to the checked-out source/pins, but default generated
    # evidence to this case's temporary root rather than reports/ in the repo.
    root = tmp_path / ".ci-tools/unit-execution"
    (root / "security").mkdir(parents=True)
    (root / "security/tools.json").write_bytes((evidence.ROOT / "security/tools.json").read_bytes())
    for module in (evidence, ci_checks, image_delivery, security_notifications):
        monkeypatch.setattr(module, "ROOT", root)
    clean = evidence.test_environment(dict(os.environ))
    for key in list(os.environ):
        if key not in clean:
            monkeypatch.delenv(key, raising=False)

    def within_test(file: object) -> None:
        if isinstance(file, (str, bytes, os.PathLike)):
            path = Path(os.fsdecode(file)).resolve()
            if not path.is_relative_to(tmp_path.resolve()):
                raise AssertionError("Unit test attempted a write outside its temporary directory")

    def guarded_open(original):
        def open_file(file, mode="r", *args, **kwargs):
            if any(flag in mode for flag in "wax+"):
                within_test(file)
            return original(file, mode, *args, **kwargs)
        return open_file
    monkeypatch.setattr(builtins, "open", guarded_open(builtins.open))
    monkeypatch.setattr(io, "open", guarded_open(io.open))

    def no_network(*args, **kwargs):
        raise AssertionError("External network operations must be mocked in unit tests")
    monkeypatch.setattr(urllib.request.OpenerDirector, "open", no_network)
    monkeypatch.setattr(urllib.request, "urlopen", no_network)
    monkeypatch.setattr(socket, "create_connection", no_network)
    monkeypatch.setattr(httpx.HTTPTransport, "handle_request", no_network)
    monkeypatch.setattr(httpx.AsyncHTTPTransport, "handle_async_request", no_network)
    # Windows asyncio may construct a stdlib loopback socketpair internally.
    # Permit only that implementation detail, not arbitrary localhost clients.
    def guard_connect(original):
        def connect(sock, address):
            internal_pair = (isinstance(address, tuple) and address[0] in {"127.0.0.1", "::1"}
                             and any(frame.function in {"socketpair", "_fallback_socketpair"} and frame.filename == socket.__file__
                                     for frame in inspect.stack()))
            if internal_pair:
                return original(sock, address)
            return no_network()
        return connect
    monkeypatch.setattr(socket.socket, "connect", guard_connect(socket.socket.connect))
    monkeypatch.setattr(socket.socket, "connect_ex", guard_connect(socket.socket.connect_ex))

    original_popen = subprocess.Popen
    def local_git_only(command, *args, **kwargs):
        # Existing source-snapshot tests need local scratch Git repositories.
        # No fetch/push/hooks, Docker, Cosign, scanner or arbitrary process launch.
        if not isinstance(command, list) or len(command) < 2 or Path(command[0]).name.lower() not in {"git", "git.exe"}:
            raise AssertionError("External processes must be mocked in unit tests")
        if command[1] not in {"init", "add", "ls-files", "rev-parse"}:
            raise AssertionError("Only local test Git operations are permitted")
        if command[1] in {"init", "add"}:
            within_test(kwargs.get("cwd", Path.cwd()))
        return original_popen(command, *args, **kwargs)
    monkeypatch.setattr(subprocess, "Popen", local_git_only)
