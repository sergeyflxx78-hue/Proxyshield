"""Установка TCP-туннеля через вышестоящий прокси: HTTP CONNECT, SOCKS4(a), SOCKS5."""

from __future__ import annotations

import socket
import struct

from .models import Proxy

DEFAULT_TIMEOUT = 10.0


class UpstreamError(Exception):
    """Ошибка при подключении через вышестоящий прокси."""


def _recv_exact(sock: socket.socket, n: int) -> bytes:
    chunks = []
    remaining = n
    while remaining:
        chunk = sock.recv(remaining)
        if not chunk:
            raise UpstreamError("прокси закрыл соединение")
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def _http_connect(sock: socket.socket, host: str, port: int) -> None:
    display_host = f"[{host}]" if ":" in host and not host.startswith("[") else host
    request = (
        f"CONNECT {display_host}:{port} HTTP/1.1\r\n"
        f"Host: {display_host}:{port}\r\n"
        "Proxy-Connection: keep-alive\r\n"
        "User-Agent: ProxyShield/1.0\r\n"
        "\r\n"
    )
    sock.sendall(request.encode("latin-1"))
    data = b""
    while b"\r\n\r\n" not in data:
        chunk = sock.recv(4096)
        if not chunk:
            raise UpstreamError("прокси закрыл соединение при CONNECT")
        data += chunk
        if len(data) > 65536:
            raise UpstreamError("слишком длинный ответ прокси на CONNECT")
    head = data.split(b"\r\n\r\n", 1)[0]
    status_line = head.split(b"\r\n", 1)[0].decode("latin-1", "replace")
    parts = status_line.split()
    if len(parts) < 2 or parts[1] != "200":
        raise UpstreamError(f"HTTP CONNECT отклонён: {status_line}")


def _socks5_handshake(sock: socket.socket, host: str, port: int) -> None:
    sock.sendall(b"\x05\x01\x00")  # версия 5, один метод: без аутентификации
    version, method = _recv_exact(sock, 2)
    if version != 5 or method != 0:
        raise UpstreamError("SOCKS5: прокси требует аутентификацию")

    if _is_ipv4(host):
        atyp, addr = 1, socket.inet_aton(host)
    elif _is_ipv6(host):
        atyp, addr = 4, socket.inet_pton(socket.AF_INET6, host)
    else:
        raw = host.encode("idna")
        atyp, addr = 3, bytes([len(raw)]) + raw

    request = b"\x05\x01\x00" + bytes([atyp]) + addr + struct.pack("!H", port)
    sock.sendall(request)
    version, reply, _rsv, atyp_reply = _recv_exact(sock, 4)
    if reply != 0:
        raise UpstreamError(f"SOCKS5: код ошибки {reply}")
    if atyp_reply == 1:
        _recv_exact(sock, 4)
    elif atyp_reply == 4:
        _recv_exact(sock, 16)
    elif atyp_reply == 3:
        length = _recv_exact(sock, 1)[0]
        _recv_exact(sock, length)
    _recv_exact(sock, 2)


def _socks4_handshake(sock: socket.socket, host: str, port: int) -> None:
    if _is_ipv4(host):
        tail = socket.inet_aton(host) + b"\x00"
    else:
        # SOCKS4a: хостнейм передаётся удалённой стороне, локальный DNS не нужен
        tail = b"\x00\x00\x00\x01\x00" + host.encode("idna") + b"\x00"
    sock.sendall(b"\x04\x01" + struct.pack("!H", port) + tail)
    reply = _recv_exact(sock, 8)
    if reply[1] != 0x5A:
        raise UpstreamError("SOCKS4: запрос отклонён")


def _is_ipv4(host: str) -> bool:
    try:
        socket.inet_pton(socket.AF_INET, host)
        return True
    except OSError:
        return False


def _is_ipv6(host: str) -> bool:
    try:
        socket.inet_pton(socket.AF_INET6, host)
        return True
    except OSError:
        return False


def open_tunnel(proxy: Proxy, host: str, port: int, timeout: float = DEFAULT_TIMEOUT) -> socket.socket:
    """Открывает TCP-соединение к ``host:port`` через ``proxy``. Возвращает готовый сокет."""
    try:
        sock = socket.create_connection((proxy.host, proxy.port), timeout=timeout)
    except OSError as exc:
        raise UpstreamError(f"нет соединения с прокси {proxy.address}: {exc}") from exc

    try:
        sock.settimeout(timeout)
        if proxy.protocol == "http":
            _http_connect(sock, host, port)
        elif proxy.protocol == "socks5":
            _socks5_handshake(sock, host, port)
        elif proxy.protocol == "socks4":
            _socks4_handshake(sock, host, port)
        else:
            raise UpstreamError(f"неизвестный протокол: {proxy.protocol}")
        sock.settimeout(None)
        return sock
    except BaseException:
        sock.close()
        raise
