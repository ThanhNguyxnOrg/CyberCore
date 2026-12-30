import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from cybercore.core.config import CyberCoreSettings
from cybercore.core.service import CyberCoreService
from cybercore.domain.models import ErrorCode


def test_service_end_to_end_http_probe_and_scope(tmp_path: Path) -> None:
    class Handler(BaseHTTPRequestHandler):
        def do_HEAD(self) -> None:  # noqa: N802
            self.send_response(204)
            self.end_headers()

        def log_message(self, format: str, *args: object) -> None:
            return

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        settings = CyberCoreSettings(state_dir=tmp_path / "state")
        svc = CyberCoreService(settings=settings)

        # Unknown tool
        missing = svc.run_tool("no_such_tool")
        assert not missing.ok
        assert missing.error is not None
        assert missing.error.code == ErrorCode.TOOL_NOT_FOUND

        # Scope denied by default
        denied = svc.run_tool("http_probe", {"target": f"http://127.0.0.1:{port}/"})
        assert not denied.ok
        assert denied.error is not None
        assert denied.error.code == ErrorCode.SCOPE_DENIED

        # Allowed run persists evidence + output ref + SARIF
        ok_resp = svc.run_tool(
            "http_probe",
            {"target": f"http://127.0.0.1:{port}/"},
            allow_scope=True,
        )
        assert ok_resp.ok
        assert ok_resp.evidence_id is not None
        assert ok_resp.stdout_ref is not None

        page = svc.read_output(ok_resp.stdout_ref, offset=0, limit=500)
        assert '"status_code": 204' in page["content"]

        rec = svc.get_evidence(ok_resp.evidence_id)
        assert rec is not None
        assert rec.stdout_sha256 is not None

        sarif = svc.export_sarif()
        assert sarif["version"] == "2.1.0"
        assert len(sarif["runs"][0]["results"]) >= 1
    finally:
        server.shutdown()
        server.server_close()
