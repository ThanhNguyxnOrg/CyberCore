import ipaddress
import socket
import threading
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from cybercore.domain.models import ScopePolicy
from cybercore.runtime.egress import (
    EgressAllowlist,
    EgressProxyServer,
    build_egress_allowlist,
)


def test_build_egress_allowlist_blocks_private_and_mapped_ipv6() -> None:
    strict = ScopePolicy(allow_all=True, allow_private_ips=False)
    with pytest.raises(ValueError, match="allow_private_ips"):
        build_egress_allowlist("127.0.0.1", strict)
    with pytest.raises(ValueError, match="allow_private_ips"):
        build_egress_allowlist("::ffff:127.0.0.1", strict)
    with pytest.raises(ValueError, match="non-public"):
        build_egress_allowlist(
            "https://rebind.example.com/",
            strict,
            resolved_ips_override=[ipaddress.IPv4Address("169.254.169.254")],
        )


def test_build_egress_allowlist_enforces_scope_policy() -> None:
    policy = ScopePolicy(
        allowed_hosts=["in-scope.example", "*.ok.example"],
        allowed_cidrs=["93.184.216.0/24"],
        denied_hosts=["blocked.ok.example"],
        allow_private_ips=False,
    )
    with pytest.raises(ValueError, match="denied by ScopePolicy"):
        build_egress_allowlist(
            "https://other.example/",
            policy,
            resolved_ips_override=[ipaddress.IPv4Address("93.184.216.34")],
        )
    with pytest.raises(ValueError, match="denied by ScopePolicy"):
        build_egress_allowlist(
            "https://blocked.ok.example/",
            policy,
            resolved_ips_override=[ipaddress.IPv4Address("93.184.216.34")],
        )
    allowed_cidr = build_egress_allowlist("93.184.216.34", policy)
    assert allowed_cidr.resolve_pinned("93.184.216.34") == "93.184.216.34"


def test_egress_allowlist_pins_ip_without_second_dns_lookup() -> None:
    strict = ScopePolicy(allow_all=True, allow_private_ips=False)
    allowlist = build_egress_allowlist(
        "https://public.example.com/",
        strict,
        resolved_ips_override=[ipaddress.IPv4Address("93.184.216.34")],
    )
    assert allowlist.resolve_pinned("public.example.com") == "93.184.216.34"
    assert allowlist.resolve_pinned("other.example.com") is None
    assert allowlist.resolve_pinned("127.0.0.1") is None


def test_egress_proxy_enforces_pinned_allowlist_for_http_and_connect() -> None:
    class TargetHandler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802
            body = b"pinned-ok"
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format: str, *args: object) -> None:
            return

    target_server = ThreadingHTTPServer(("127.0.0.1", 0), TargetHandler)
    target_port = target_server.server_address[1]
    t = threading.Thread(target=target_server.serve_forever, daemon=True)
    t.start()

    allowlist = EgressAllowlist(
        pinned_hosts={"pinned.example.test": ["127.0.0.1"]},
        allowed_ips=["127.0.0.1"],
        allowed_ports=[target_port],
        allow_private_ips=True,
    )
    try:
        with EgressProxyServer(allowlist) as proxy:
            proxy_handler = urllib.request.ProxyHandler({"http": proxy.url})
            opener = urllib.request.build_opener(proxy_handler)

            # Allowed hostname reaches the pinned 127.0.0.1 server even though it is not in DNS.
            with opener.open(f"http://pinned.example.test:{target_port}/", timeout=5) as resp:  # noqa: S310
                assert resp.status == 200
                assert resp.read() == b"pinned-ok"

            # Disallowed hostname is rejected with 403.
            with pytest.raises(urllib.error.HTTPError) as exc_host:
                opener.open(f"http://evil.example.test:{target_port}/", timeout=5)  # noqa: S310
            assert exc_host.value.code == 403

            # Disallowed port is rejected with 403.
            with pytest.raises(urllib.error.HTTPError) as exc_port:
                opener.open("http://pinned.example.test:22/", timeout=5)  # noqa: S310
            assert exc_port.value.code == 403

            # CONNECT tunneling works only for pinned host + allowed port.
            _, proxy_port_str = proxy.url.rsplit(":", 1)
            with socket.create_connection(("127.0.0.1", int(proxy_port_str)), timeout=5) as sock:
                req = (
                    f"CONNECT pinned.example.test:{target_port} HTTP/1.1\r\n"
                    "Host: pinned.example.test\r\n\r\n"
                )
                sock.sendall(req.encode())
                first_line = sock.recv(4096).splitlines()[0]
                assert b"200" in first_line

            with socket.create_connection(("127.0.0.1", int(proxy_port_str)), timeout=5) as sock:
                req = (
                    f"CONNECT evil.example.test:{target_port} HTTP/1.1\r\n"
                    "Host: evil.example.test\r\n\r\n"
                )
                sock.sendall(req.encode())
                first_line = sock.recv(4096).splitlines()[0]
                assert b"403" in first_line
    finally:
        target_server.shutdown()
        target_server.server_close()
