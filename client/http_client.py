from __future__ import annotations

import asyncio
import ssl
from collections import deque
from dataclasses import dataclass
from typing import AsyncGenerator, Deque, Dict, Optional, Tuple
from urllib.parse import urlparse


@dataclass
class HTTPResponse:
    status: int
    headers: Dict[str, str]
    body: bytes


class HTTPError(Exception):
    pass


def _parse_headers(raw_headers: Dict[str, str]) -> Dict[str, str]:
    return {k.lower(): v for k, v in raw_headers.items()}


async def _read_response(reader: asyncio.StreamReader) -> Tuple[int, Dict[str, str]]:
    status_line = await reader.readline()
    if not status_line:
        raise HTTPError("Empty response")
    parts = status_line.decode().strip().split(None, 2)
    if len(parts) < 2:
        raise HTTPError(f"Malformed status line: {status_line!r}")
    status = int(parts[1])
    headers: Dict[str, str] = {}
    while True:
        line = await reader.readline()
        if line in (b"\r\n", b"\n", b""):
            break
        key, _, value = line.decode().partition(":")
        headers[key.strip()] = value.strip()
    return status, _parse_headers(headers)


async def _read_body(reader: asyncio.StreamReader, headers: Dict[str, str]) -> bytes:
    if headers.get("transfer-encoding") == "chunked":
        chunks = []
        while True:
            size_line = await reader.readline()
            if not size_line:
                break
            size = int(size_line.strip(), 16)
            if size == 0:
                await reader.readline()  # trailing CRLF
                break
            chunk = await reader.readexactly(size)
            chunks.append(chunk)
            await reader.readexactly(2)  # CRLF
        return b"".join(chunks)
    if "content-length" in headers:
        remaining = int(headers["content-length"])
        return await reader.readexactly(remaining)
    chunks = []
    while True:
        chunk = await reader.read(4096)
        if not chunk:
            break
        chunks.append(chunk)
    return b"".join(chunks)


async def _stream_body(reader: asyncio.StreamReader, headers: Dict[str, str]) -> AsyncGenerator[bytes, None]:
    if headers.get("transfer-encoding") == "chunked":
        while True:
            size_line = await reader.readline()
            if not size_line:
                break
            size = int(size_line.strip(), 16)
            if size == 0:
                await reader.readline()
                break
            data = await reader.readexactly(size)
            # Debug hook: surface chunk timings for SSE investigations.
            # We guard the import to avoid log noise in normal operation.
            try:
                import logging

                logging.getLogger("hostroxy").debug(
                    "HTTP stream chunk bytes=%d preview=%s",
                    len(data),
                    data[:16].hex(),
                )
            except Exception:
                pass
            yield data
            await reader.readexactly(2)
    else:
        while True:
            data = await reader.read(4096)
            if not data:
                break
            try:
                import logging

                logging.getLogger("hostroxy").debug(
                    "HTTP stream chunk bytes=%d preview=%s",
                    len(data),
                    data[:16].hex(),
                )
            except Exception:
                pass
            yield data


class AsyncHTTPClient:
    def __init__(self, base_url: str, timeout: float = 15.0, skip_verification: bool = False) -> None:
        self.base = urlparse(base_url)
        if self.base.scheme not in ("https", "http"):
            raise ValueError("Only http or https schemes are supported")
        self.timeout = timeout
        self.use_tls = self.base.scheme == "https"
        self.host = self.base.hostname or ""
        if not self.host:
            raise ValueError("Base URL must include a host")
        self.port = self.base.port or (443 if self.use_tls else 80)
        default_port = 443 if self.use_tls else 80
        self.host_header = self.host if self.port == default_port else f"{self.host}:{self.port}"
        if self.use_tls:
            ctx = ssl.create_default_context()
            if skip_verification:
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
            self.ssl_context = ctx
        else:
            self.ssl_context = None

    async def request(
        self,
        method: str,
        path: str,
        headers: Optional[Dict[str, str]] = None,
        body: bytes | None = None,
    ) -> HTTPResponse:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(self.host, self.port, ssl=self.ssl_context if self.use_tls else None),
            timeout=self.timeout,
        )
        try:
            response = await self._request_with_connection(reader, writer, method, path, headers, body)
        finally:
            writer.close()
            await writer.wait_closed()
        return response

    async def _request_with_connection(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        method: str,
        path: str,
        headers: Optional[Dict[str, str]],
        body: bytes | None,
    ) -> HTTPResponse:
        headers = headers or {}
        headers.setdefault("Host", self.host_header)
        headers.setdefault("User-Agent", "hostroxy-client/1.0")
        headers.setdefault("Connection", "close")
        payload = body or b""
        if payload and "content-length" not in {k.lower() for k in headers}:
            headers["Content-Length"] = str(len(payload))
        request_head = f"{method.upper()} {path} HTTP/1.1\r\n"
        for key, value in headers.items():
            request_head += f"{key}: {value}\r\n"
        request_head += "\r\n"
        writer.write(request_head.encode() + payload)
        await writer.drain()
        status, resp_headers = await _read_response(reader)
        body_bytes = await _read_body(reader, resp_headers)
        return HTTPResponse(status=status, headers=resp_headers, body=body_bytes)

    async def stream(
        self,
        method: str,
        path: str,
        headers: Optional[Dict[str, str]] = None,
        body: bytes | None = None,
    ) -> Tuple[Dict[str, str], AsyncGenerator[bytes, None]]:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(self.host, self.port, ssl=self.ssl_context if self.use_tls else None),
            timeout=self.timeout,
        )
        headers = headers or {}
        headers.setdefault("Host", self.host_header)
        headers.setdefault("User-Agent", "hostroxy-client/1.0")
        headers.setdefault("Connection", "keep-alive")
        payload = body or b""
        if payload:
            headers["Content-Length"] = str(len(payload))
        request_head = f"{method.upper()} {path} HTTP/1.1\r\n"
        for key, value in headers.items():
            request_head += f"{key}: {value}\r\n"
        request_head += "\r\n"
        writer.write(request_head.encode() + payload)
        await writer.drain()
        status, resp_headers = await _read_response(reader)
        if status >= 400:
            writer.close()
            await writer.wait_closed()
            raise HTTPError(f"Unexpected status {status}")

        async def generator() -> AsyncGenerator[bytes, None]:
            try:
                async for chunk in _stream_body(reader, resp_headers):
                    yield chunk
            finally:
                writer.close()
                await writer.wait_closed()

        return resp_headers, generator()


class KeepAliveConnection:
    def __init__(self, client: AsyncHTTPClient) -> None:
        self.client = client
        self.reader: Optional[asyncio.StreamReader] = None
        self.writer: Optional[asyncio.StreamWriter] = None
        self.closed = False

    async def _ensure(self) -> None:
        if self.closed:
            raise HTTPError("Connection closed")
        if self.reader and self.writer:
            return
        self.reader, self.writer = await asyncio.wait_for(
            asyncio.open_connection(
                self.client.host,
                self.client.port,
                ssl=self.client.ssl_context if self.client.use_tls else None,
            ),
            timeout=self.client.timeout,
        )

    async def request(
        self,
        method: str,
        path: str,
        headers: Optional[Dict[str, str]] = None,
        body: bytes | None = None,
    ) -> HTTPResponse:
        await self._ensure()
        assert self.reader and self.writer
        headers = headers or {}
        headers.setdefault("Host", self.client.host_header)
        headers.setdefault("User-Agent", "hostroxy-client/1.0")
        headers.setdefault("Connection", "keep-alive")
        payload = body or b""
        if payload and "content-length" not in {k.lower() for k in headers}:
            headers["Content-Length"] = str(len(payload))
        request_head = f"{method.upper()} {path} HTTP/1.1\r\n"
        for key, value in headers.items():
            request_head += f"{key}: {value}\r\n"
        request_head += "\r\n"
        self.writer.write(request_head.encode() + payload)
        await self.writer.drain()
        status, resp_headers = await _read_response(self.reader)
        body_bytes = await _read_body(self.reader, resp_headers)
        if resp_headers.get("connection") == "close":
            await self.close()
        return HTTPResponse(status=status, headers=resp_headers, body=body_bytes)

    async def close(self) -> None:
        if self.writer:
            self.writer.close()
            try:
                await self.writer.wait_closed()
            finally:
                self.reader = None
                self.writer = None
        self.closed = True


class KeepAlivePool:
    def __init__(self, client: AsyncHTTPClient, max_size: int) -> None:
        self.client = client
        self.max_size = max(1, max_size)
        self._idle: Deque[KeepAliveConnection] = deque()
        self._in_use: set[KeepAliveConnection] = set()
        self._lock = asyncio.Lock()
        self._condition = asyncio.Condition(self._lock)

    async def acquire(self) -> KeepAliveConnection:
        async with self._condition:
            while True:
                while self._idle:
                    conn = self._idle.popleft()
                    if conn.closed:
                        continue
                    self._in_use.add(conn)
                    return conn
                if len(self._in_use) < self.max_size:
                    conn = KeepAliveConnection(self.client)
                    self._in_use.add(conn)
                    return conn
                await self._condition.wait()

    async def release(self, conn: KeepAliveConnection) -> None:
        async with self._condition:
            self._in_use.discard(conn)
            if conn.closed:
                return
            self._idle.append(conn)
            self._condition.notify()

    async def close_all(self) -> None:
        async with self._condition:
            conns = list(self._idle) + list(self._in_use)
            self._idle.clear()
            self._in_use.clear()
            self._condition.notify_all()
        await asyncio.gather(*[conn.close() for conn in conns if not conn.closed], return_exceptions=True)
