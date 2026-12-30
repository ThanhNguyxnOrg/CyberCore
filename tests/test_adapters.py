import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from cybercore.adapters.http_probe import HttpProbeAdapter, HttpProbeInput
from cybercore.adapters.nmap import NmapAdapter, NmapInput
from cybercore.adapters.pd_httpx import PdHttpxInput, ProjectDiscoveryHttpxAdapter
from cybercore.domain.models import ExecutionResult


class _FakeBackend:
    def __init__(self, stdout: str, stderr: str = "", exit_code: int = 0) -> None:
        self._stdout = stdout
        self._stderr = stderr
        self._exit_code = exit_code

    def execute(
        self,
        command: list[str],
        *,
        timeout_seconds: int = 120,
        cwd: Path | None = None,
    ) -> ExecutionResult:
        return ExecutionResult(
            exit_code=self._exit_code,
            stdout=self._stdout,
            stderr=self._stderr,
            duration_ms=5,
            command=command,
        )


def test_http_probe_against_local_server() -> None:
    class Handler(BaseHTTPRequestHandler):
        def do_HEAD(self) -> None:  # noqa: N802
            self.send_response(200)
            self.send_header("Server", "TestServer/1.0")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()

        def log_message(self, format: str, *args: object) -> None:
            return

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        adapter = HttpProbeAdapter()
        params = HttpProbeInput(target=f"http://127.0.0.1:{port}/")
        raw = adapter.execute_in_process(params)
        parsed = adapter.parse_output(raw, params)
        assert raw.exit_code == 0
        assert parsed.data["status_code"] == 200
        assert parsed.data["server"] == "TestServer/1.0"
        assert "x-content-type-options" not in parsed.data["missing_security_headers"]
        assert "content-security-policy" in parsed.data["missing_security_headers"]
        assert len(parsed.findings) == 1
    finally:
        server.shutdown()
        server.server_close()


def test_nmap_build_command_and_parse_xml() -> None:
    adapter = NmapAdapter()
    params = NmapInput(target="127.0.0.1", ports="22,80,443", service_detection=True, timing=4)
    cmd = adapter.build_command(params, binary_path="nmap")
    assert cmd == ["nmap", "-oX", "-", "-T4", "-Pn", "-p", "22,80,443", "-sV", "--", "127.0.0.1"]

    xml = """<?xml version="1.0"?>
    <nmaprun>
      <host>
        <address addr="127.0.0.1" addrtype="ipv4"/>
        <ports>
          <port protocol="tcp" portid="80">
            <state state="open"/>
            <service name="http" product="nginx" version="1.26"/>
          </port>
          <port protocol="tcp" portid="22">
            <state state="closed"/>
          </port>
        </ports>
      </host>
    </nmaprun>"""
    parsed = adapter.parse_output(
        ExecutionResult(exit_code=0, stdout=xml, stderr="", duration_ms=10),
        params,
    )
    assert parsed.data["open_port_count"] == 1
    assert parsed.findings[0].rule_id == "nmap.open_port"
    assert "80/tcp" in parsed.findings[0].title


def test_nmap_rejects_xml_entity_injection() -> None:
    adapter = NmapAdapter()
    params = NmapInput(target="127.0.0.1")
    evil_xml = '<!ENTITY xxe SYSTEM "file:///etc/passwd"><nmaprun></nmaprun>'
    parsed = adapter.parse_output(
        ExecutionResult(exit_code=0, stdout=evil_xml, stderr="", duration_ms=1),
        params,
    )
    assert parsed.data["hosts"] == []
    assert "Rejected" in parsed.summary


def test_pd_httpx_rejects_python_httpx_and_parses_jsonl(monkeypatch: object) -> None:
    adapter = ProjectDiscoveryHttpxAdapter()
    monkeypatch.setattr(adapter, "resolve_binary", lambda: "/usr/bin/httpx")  # type: ignore[attr-defined]

    python_probe = adapter.probe(_FakeBackend("httpx 0.28.1"))
    assert not python_probe.available
    assert "not ProjectDiscovery" in (python_probe.reason or "")

    pd_probe = adapter.probe(_FakeBackend("[INF] Current Version: v1.6.10 (ProjectDiscovery)"))
    assert pd_probe.available

    params = PdHttpxInput(target="https://example.com")
    assert params.follow_redirects is False
    assert "-follow-redirects" not in adapter.build_command(params, binary_path="httpx")
    jsonl = (
        '{"url":"https://example.com","status_code":200,"title":"Example","tech":["Cloudflare"]}\n'
    )
    parsed = adapter.parse_output(
        ExecutionResult(exit_code=0, stdout=jsonl, stderr="", duration_ms=12),
        params,
    )
    assert parsed.data["count"] == 1
    assert parsed.findings[0].rule_id == "pd_httpx.endpoint"


def test_http_probe_blocks_cross_host_redirect() -> None:
    class RedirectHandler(BaseHTTPRequestHandler):
        def do_HEAD(self) -> None:  # noqa: N802
            self.send_response(302)
            self.send_header("Location", "http://169.254.169.254/latest/meta-data/")
            self.end_headers()

        def log_message(self, format: str, *args: object) -> None:
            return

    server = ThreadingHTTPServer(("127.0.0.1", 0), RedirectHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        adapter = HttpProbeAdapter()
        params = HttpProbeInput(target=f"http://127.0.0.1:{port}/", follow_redirects=True)
        raw = adapter.execute_in_process(params)
        parsed = adapter.parse_output(raw, params)
        assert raw.exit_code == 0
        assert parsed.data["status_code"] == 302
        assert parsed.data["final_url"] == f"http://127.0.0.1:{port}/"
    finally:
        server.shutdown()
        server.server_close()
