"""Pinned egress allowlist and stdlib HTTP/CONNECT proxy preventing DNS TOCTOU/rebinding."""

from __future__ import annotations

import ipaddress
import select
import socket
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import urlparse

from pydantic import BaseModel, Field

from cybercore.domain.models import RiskLevel, ScopePolicy, ToolManifest
from cybercore.policy.engine import (
    PermissionEngine,
    _is_ip,
    _is_non_public_ip,
    extract_host,
    resolve_host_ips,
)


class EgressAllowlist(BaseModel):
    """Frozen snapshot of pre-validated destination IPs for a single execution."""

    pinned_hosts: dict[str, list[str]] = Field(default_factory=dict)
    allowed_ips: list[str] = Field(default_factory=list)
    allowed_ports: list[int] | None = None
    allow_private_ips: bool = False

    def is_port_allowed(self, port: int) -> bool:
        if port < 1 or port > 65535:
            return False
        if self.allowed_ports is None:
            return True
        return port in self.allowed_ports

    def resolve_pinned(self, host: str) -> str | None:
        """Return a pre-validated IP for ``host`` without performing any new DNS lookup."""
        normalized = host.strip().lower().rstrip(".").strip("[]")
        if not normalized:
            return None
        literal = _is_ip(normalized)
        if literal is not None:
            if not self.allow_private_ips and _is_non_public_ip(literal):
                return None
            return str(literal) if str(literal) in self.allowed_ips else None
        candidates = self.pinned_hosts.get(normalized)
        if not candidates:
            return None
        for raw_ip in candidates:
            addr = _is_ip(raw_ip)
            if addr is None:
                continue
            if not self.allow_private_ips and _is_non_public_ip(addr):
                continue
            return str(addr)
        return None


def build_egress_allowlist(
    target: str,
    policy: ScopePolicy,
    *,
    allowed_ports: list[int] | None = None,
    resolved_ips_override: list[ipaddress.IPv4Address | ipaddress.IPv6Address] | None = None,
) -> EgressAllowlist:
    """Resolve and validate ``target`` once against ``policy`` into a pinned allowlist.

    Enforces the authoritative ``PermissionEngine`` scope decision (``allowed_hosts``,
    ``allowed_cidrs``, ``denied_hosts``, ``allow_all``, and ``allow_private_ips``) before
    pinning. Raises ``ValueError`` if the target is denied, cannot be parsed, fails to
    resolve, or resolves to any non-public IP when ``policy.allow_private_ips`` is ``False``.
    """
    host = extract_host(target)
    if host is None:
        raise ValueError(f"Cannot build egress allowlist for invalid host target: {target!r}")

    # Enforce authoritative allow/deny rules before DNS pinning (avoid live DNS when overridden).
    scope_policy = (
        policy.model_copy(update={"allow_private_ips": True})
        if resolved_ips_override is not None
        else policy
    )
    probe_manifest = ToolManifest(
        name="_egress_allowlist",
        category="policy",
        summary="Internal egress allowlist check",
        risk_level=RiskLevel.READ_ONLY,
        requires_target=True,
    )
    decision = PermissionEngine(scope_policy).evaluate(probe_manifest, target=target)
    if not decision.allowed:
        raise ValueError(f"Target '{target}' denied by ScopePolicy: {decision.reason}")

    literal = _is_ip(host)
    if literal is not None:
        if not policy.allow_private_ips and _is_non_public_ip(literal):
            raise ValueError(f"Target IP '{literal}' is blocked by allow_private_ips=False.")
        return EgressAllowlist(
            allowed_ips=[str(literal)],
            allowed_ports=allowed_ports,
            allow_private_ips=policy.allow_private_ips,
        )

    ips = resolved_ips_override if resolved_ips_override is not None else resolve_host_ips(host)
    if not ips:
        raise ValueError(f"Hostname '{host}' resolved to no IP addresses.")

    validated: list[str] = []
    for ip in ips:
        if not policy.allow_private_ips and _is_non_public_ip(ip):
            raise ValueError(
                f"Hostname '{host}' resolved to non-public address '{ip}' "
                "which is blocked by allow_private_ips=False."
            )
        validated.append(str(ip))

    return EgressAllowlist(
        pinned_hosts={host: validated},
        allowed_ips=validated,
        allowed_ports=allowed_ports,
        allow_private_ips=policy.allow_private_ips,
    )


def _relay(left: socket.socket, right: socket.socket, timeout: float = 30.0) -> None:
    """Bi-directionally copy bytes between two sockets until EOF or idle timeout."""
    sockets = [left, right]
    try:
        while True:
            readable, _, errored = select.select(sockets, [], sockets, timeout)
            if errored or not readable:
                break
            for sock in readable:
                data = sock.recv(65536)
                if not data:
                    return
                peer = right if sock is left else left
                peer.sendall(data)
    except OSError:
        return


def _make_handler(
    allowlist: EgressAllowlist, connect_timeout: float
) -> type[BaseHTTPRequestHandler]:
    class _PinnedProxyHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, format: str, *args: Any) -> None:
            return

        def _deny(self, code: int, message: str) -> None:
            body = message.encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def _open_pinned(self, host: str, port: int) -> socket.socket | None:
            if not allowlist.is_port_allowed(port):
                self._deny(403, f"Port {port} blocked by CyberCore egress policy.")
                return None
            pinned_ip = allowlist.resolve_pinned(host)
            if pinned_ip is None:
                self._deny(403, f"Host '{host}' blocked by CyberCore egress allowlist.")
                return None
            try:
                return socket.create_connection((pinned_ip, port), timeout=connect_timeout)
            except OSError as exc:
                self._deny(502, f"Upstream connection to pinned IP failed: {exc}")
                return None

        def do_CONNECT(self) -> None:  # noqa: N802
            host_port = self.path.strip()
            if host_port.startswith("[") and "]:" in host_port:
                host, port_str = host_port[1:].split("]:", 1)
            elif ":" in host_port:
                host, port_str = host_port.rsplit(":", 1)
            else:
                self._deny(400, "Invalid CONNECT target.")
                return
            try:
                port = int(port_str)
            except ValueError:
                self._deny(400, "Invalid CONNECT port.")
                return

            upstream = self._open_pinned(host, port)
            if upstream is None:
                return
            try:
                self.send_response(200, "Connection Established")
                self.end_headers()
                _relay(self.connection, upstream)
            finally:
                upstream.close()

        def _forward_http(self) -> None:
            parsed = urlparse(self.path)
            if parsed.scheme != "http" or not parsed.hostname:
                self._deny(400, "Only absolute http:// proxy URLs are supported.")
                return
            port = parsed.port or 80
            upstream = self._open_pinned(parsed.hostname, port)
            if upstream is None:
                return
            try:
                path = parsed.path or "/"
                if parsed.query:
                    path = f"{path}?{parsed.query}"
                request_lines = [f"{self.command} {path} HTTP/1.1"]
                for key, val in self.headers.items():
                    if key.lower() in {"proxy-connection", "proxy-authorization", "connection"}:
                        continue
                    request_lines.append(f"{key}: {val}")
                request_lines.append("Connection: close")
                raw_req = ("\r\n".join(request_lines) + "\r\n\r\n").encode("latin-1")
                upstream.sendall(raw_req)

                content_len = int(self.headers.get("Content-Length", "0") or "0")
                if content_len > 0:
                    upstream.sendall(self.rfile.read(content_len))

                while True:
                    chunk = upstream.recv(65536)
                    if not chunk:
                        break
                    self.connection.sendall(chunk)
            finally:
                upstream.close()

        def do_GET(self) -> None:  # noqa: N802
            self._forward_http()

        def do_HEAD(self) -> None:  # noqa: N802
            self._forward_http()

        def do_POST(self) -> None:  # noqa: N802
            self._forward_http()

    return _PinnedProxyHandler


class EgressProxyServer:
    """In-process HTTP/CONNECT egress proxy enforcing a pinned ``EgressAllowlist``."""

    def __init__(
        self,
        allowlist: EgressAllowlist,
        *,
        bind_host: str = "127.0.0.1",
        port: int = 0,
        connect_timeout: float = 10.0,
    ) -> None:
        self.allowlist = allowlist
        self._bind_host = bind_host
        self._port = port
        self._connect_timeout = connect_timeout
        self._server: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None

    @property
    def url(self) -> str:
        if self._server is None:
            raise RuntimeError("EgressProxyServer is not started.")
        raw_host = self._server.server_address[0]
        host = raw_host.decode("utf-8") if isinstance(raw_host, bytes) else str(raw_host)
        port = self._server.server_address[1]
        return f"http://{host}:{port}"

    def start(self) -> str:
        if self._server is not None:
            return self.url
        handler = _make_handler(self.allowlist, self._connect_timeout)
        self._server = ThreadingHTTPServer((self._bind_host, self._port), handler)
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()
        return self.url

    def stop(self) -> None:
        if self._server is None:
            return
        self._server.shutdown()
        self._server.server_close()
        self._server = None
        if self._thread is not None:
            self._thread.join(timeout=2)
            self._thread = None

    def __enter__(self) -> EgressProxyServer:
        self.start()
        return self

    def __exit__(self, *args: object) -> None:
        self.stop()
