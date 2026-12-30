import sys

from cybercore.runtime.local import LocalProcessBackend


def test_local_backend_executes_without_shell() -> None:
    backend = LocalProcessBackend()
    res = backend.execute([sys.executable, "-c", "print('cybercore-ok')"], timeout_seconds=10)
    assert res.exit_code == 0
    assert not res.timed_out
    assert "cybercore-ok" in res.stdout


def test_local_backend_captures_nonzero_exit_and_stderr() -> None:
    backend = LocalProcessBackend()
    res = backend.execute(
        [sys.executable, "-c", "import sys; sys.stderr.write('boom'); sys.exit(3)"],
        timeout_seconds=10,
    )
    assert res.exit_code == 3
    assert "boom" in res.stderr


def test_local_backend_timeout() -> None:
    backend = LocalProcessBackend()
    res = backend.execute(
        [sys.executable, "-c", "import time; time.sleep(10)"],
        timeout_seconds=1,
    )
    assert res.timed_out
    assert res.exit_code == -1
