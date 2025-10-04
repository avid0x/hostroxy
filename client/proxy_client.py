from __future__ import annotations

import asyncio
import base64
import contextlib
import json
import logging
import os
import time
from dataclasses import dataclass
from typing import Optional

from . import config as config_module
from .crypto import (
    AesMessage,
    aes_decrypt,
    aes_encrypt,
    compute_flag,
    derive_direction_keys,
    decrypt_shared_secret,
    generate_nonce,
    load_public_key,
    rsa_encrypt,
)
from .http_client import AsyncHTTPClient, HTTPError, HTTPResponse, KeepAlivePool
from .sse import parse_sse


@dataclass
class HandshakeState:
    session_id: str
    rsa_public_pem: bytes
    expires_at: float


class ProxyClient:
    def __init__(self, config: config_module.ClientConfig, logger: logging.Logger) -> None:
        self.config = config
        self.http = AsyncHTTPClient(config.base_url, timeout=config.timeout, skip_verification=config.skip_verification)
        self.logger = logger
        self.handshake: Optional[HandshakeState] = None
        self._handshake_lock = asyncio.Lock()
        self._keepalive_supported = bool(config.keepalive)
        self.keepalive_pool: Optional[KeepAlivePool] = None
        if self.config.keepalive:
            self.keepalive_pool = KeepAlivePool(self.http, self.config.keepalive_pool_size)

    def keepalive_enabled(self) -> bool:
        return self.config.keepalive and self._keepalive_supported and self.keepalive_pool is not None

    def disable_keepalive(self, reason: str) -> None:
        if not self._keepalive_supported:
            return
        self._keepalive_supported = False
        self.logger.info("Disabling keep-alive: %s", reason)
        pool = self.keepalive_pool
        self.keepalive_pool = None
        if pool:
            asyncio.create_task(pool.close_all())

    async def ensure_handshake(self) -> HandshakeState:
        async with self._handshake_lock:
            if self.handshake and self.handshake.expires_at > time.time():
                return self.handshake
            for attempt in range(1, self.config.handshake_retry + 1):
                try:
                    nonce = generate_nonce()
                    timestamp = int(time.time())
                    flag = compute_flag(nonce, timestamp, self.config.shared_secret)
                    payload = json.dumps({
                        "nonce": nonce,
                        "timestamp": timestamp,
                        "flag": flag,
                    }).encode()
                    response = await self.http.request(
                        "POST",
                        "/handshake.php",
                        headers={"Content-Type": "application/json"},
                        body=payload,
                    )
                    if response.status != 200:
                        raise HTTPError(f"Handshake failed with status {response.status}")
                    data = json.loads(response.body.decode())
                    envelope = data["rsa_envelope"]
                    rsa_pem = decrypt_shared_secret(
                        envelope["cipher"],
                        envelope["iv"],
                        envelope["tag"],
                        self.config.shared_secret,
                        data["nonce"],
                    )
                    ttl = data.get("expires_in", 0)
                    expires_at = time.time() + max(ttl - 5, 0)
                    self.handshake = HandshakeState(
                        session_id=data["session_id"],
                        rsa_public_pem=rsa_pem,
                        expires_at=expires_at,
                    )
                    self.logger.info("Handshake established", extra={"session": self.handshake.session_id})
                    return self.handshake
                except Exception as exc:
                    self.logger.error(f"Handshake attempt {attempt} failed: {exc}")
                    await asyncio.sleep(1.0)
            raise RuntimeError("Unable to complete handshake")

    def _auth_headers(self, session_id: str) -> dict[str, str]:
        ts = int(time.time())
        flag = compute_flag(session_id, ts, self.config.shared_secret)
        return {
            "X-Proxy-Session": session_id,
            "X-Proxy-Timestamp": str(ts),
            "X-Proxy-Flag": flag,
        }

    async def open_connection(self, host: str, port: int, protocol: str = "tcp") -> "ProxyConnection":
        last_error: Optional[Exception] = None
        for attempt in (1, 2):
            handshake = await self.ensure_handshake()
            rsa_pub = load_public_key(handshake.rsa_public_pem)
            channel_key = os.urandom(32)
            payload = {
                "target_host": host,
                "target_port": port,
                "protocol": protocol,
                "keepalive": self.keepalive_enabled(),
                "channel_key": base64.b64encode(channel_key).decode(),
            }
            encrypted = rsa_encrypt(json.dumps(payload).encode(), rsa_pub)
            headers = self._auth_headers(handshake.session_id)
            body = json.dumps({"payload": encrypted}).encode()
            headers.update({"Content-Type": "application/json"})
            response = await self.http.request("POST", "/create_connection.php", headers=headers, body=body)
            if response.status == 200:
                data = json.loads(response.body.decode())
                connection_id = data["connection_id"]
                self.logger.info(
                    "Opened remote connection",
                    extra={"connection": connection_id, "target": f"{host}:{port}", "protocol": protocol},
                )
                return ProxyConnection(
                    client=self,
                    connection_id=connection_id,
                    channel_key=channel_key,
                    session_id=handshake.session_id,
                    target_host=host,
                    target_port=port,
                    protocol=protocol,
                )

            body_text = response.body.decode(errors="ignore")
            last_error = HTTPError(
                f"Create connection failed with status {response.status}: {body_text}"
            )
            if response.status == 401 and "invalid_session" in body_text:
                self.logger.warning(
                    "Server reported invalid session; refreshing handshake",
                    extra={"session": handshake.session_id},
                )
                self.handshake = None
                await asyncio.sleep(0)
                continue
            break
        assert last_error is not None
        raise last_error


class ProxyConnection:
    def __init__(
        self,
        client: ProxyClient,
        connection_id: str,
        channel_key: bytes,
        session_id: str,
        target_host: str,
        target_port: int,
        protocol: str,
    ) -> None:
        self.client = client
        self.connection_id = connection_id
        self.channel_key = channel_key
        self.session_id = session_id
        self.target_host = target_host
        self.target_port = target_port
        self.protocol = protocol
        self.c2s_key, self.s2c_key = derive_direction_keys(channel_key)
        self.queue: asyncio.Queue[bytes] = asyncio.Queue(maxsize=self.client.config.receive_backlog)
        self.receiver_task: Optional[asyncio.Task[None]] = None
        self.flush_task: Optional[asyncio.Task[None]] = None
        self.sender = UpstreamSender(self)
        self.closed = False

    async def start(self) -> None:
        if self.receiver_task:
            return
        self.receiver_task = asyncio.create_task(self._receive_loop())
        self.flush_task = asyncio.create_task(self._flush_loop())

    async def _receive_loop(self) -> None:
        session_headers = self.client._auth_headers(self.session_id)
        session_headers.update({
            "X-Proxy-Connection": self.connection_id,
        })
        path = f"/receive.php?session={self.session_id}&connection={self.connection_id}"
        stream_gen = None
        agen = None
        try:
            headers, stream = await self.client.http.stream("GET", path, headers=session_headers)
            stream_gen = stream
            agen = parse_sse(stream)
            async for event in agen:
                if event.event == "data":
                    payload = json.loads(event.data)
                    message = AesMessage(iv=payload["iv"], cipher=payload["cipher"], tag=payload["tag"])
                    data = aes_decrypt(message, self.s2c_key)
                    self.client.logger.debug(
                        "Received downstream chunk bytes=%d preview=%s",
                        len(data),
                        data[:16].hex(),
                        extra={"connection": self.connection_id},
                    )
                    try:
                        self.queue.put_nowait(data)
                    except asyncio.QueueFull:
                        await self.queue.put(data)
                elif event.event == "close":
                    break
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            self.client.logger.error(
                f"Receiver loop error: {exc}",
                extra={"connection": self.connection_id},
            )
        finally:
            if agen is not None:
                with contextlib.suppress(Exception):
                    await agen.aclose()
            if stream_gen is not None:
                with contextlib.suppress(Exception):
                    await stream_gen.aclose()
            self.closed = True
            self.client.logger.info("Receiver loop terminated", extra={"connection": self.connection_id})

    async def _flush_loop(self) -> None:
        try:
            while not self.closed:
                try:
                    await asyncio.wait_for(
                        self.sender.wait_for_flush(),
                        timeout=self.client.config.send_interval,
                    )
                except asyncio.TimeoutError:
                    pass
                finally:
                    self.sender.flush_event.clear()
                try:
                    await self.sender.flush()
                except Exception as exc:
                    self.client.logger.error(
                        f"Flush loop error: {exc}",
                        extra={"connection": self.connection_id},
                    )
                    await self.sender.flush(close=True)
                    break
        except asyncio.CancelledError:
            return

    async def send(self, data: bytes) -> None:
        if self.closed:
            raise RuntimeError("Connection closed")
        await self.sender.send(data)

    async def flush(self, close: bool = False) -> None:
        await self.sender.flush(close)

    async def recv(self) -> bytes:
        if self.closed and self.queue.empty():
            raise EOFError("Connection closed")
        return await self.queue.get()

    async def close(self) -> None:
        if self.closed:
            return
        try:
            await self.sender.flush(close=True)
        finally:
            headers = self.client._auth_headers(self.session_id)
            headers["X-Proxy-Connection"] = self.connection_id
            with contextlib.suppress(Exception):
                await self.client.http.request("POST", "/close_connection.php", headers=headers)
            if self.receiver_task:
                self.receiver_task.cancel()
                with contextlib.suppress(asyncio.CancelledError):
                    await self.receiver_task
            if self.flush_task:
                self.flush_task.cancel()
                with contextlib.suppress(asyncio.CancelledError):
                    await self.flush_task
            self.closed = True


class UpstreamSender:
    def __init__(self, connection: ProxyConnection) -> None:
        self.connection = connection
        self.buffer: list[bytes] = []
        self.lock = asyncio.Lock()
        self.dispatch_lock = asyncio.Lock()
        self.failed_keepalive = False
        self._closed = False
        self._close_sent = False
        self.flush_event = asyncio.Event()

    async def send(self, data: bytes) -> None:
        flush_args: Optional[tuple[list[dict[str, str]], bool]] = None
        async with self.lock:
            if self._closed:
                raise RuntimeError("Connection closed")
            self.buffer.append(data)
            if len(self.buffer) >= self.connection.client.config.send_batch:
                flush_args = self._prepare_flush(close=False)
            else:
                self.flush_event.set()
        if flush_args:
            self.flush_event.set()
            await self._deliver(*flush_args)

    async def flush(self, close: bool = False) -> None:
        flush_args: Optional[tuple[list[dict[str, str]], bool]] = None
        async with self.lock:
            flush_args = self._prepare_flush(close=close)
            if flush_args:
                self.flush_event.set()
        if flush_args:
            await self._deliver(*flush_args)

    def _prepare_flush(self, close: bool) -> Optional[tuple[list[dict[str, str]], bool]]:
        if close:
            if self._close_sent and not self.buffer:
                return None
            self._closed = True
            self.flush_event.set()
        elif self._closed:
            return None

        if not self.buffer and not close:
            return None

        chunks = list(self.buffer)
        self.buffer.clear()
        messages = [aes_encrypt(chunk, self.connection.c2s_key).__dict__ for chunk in chunks]
        return messages, close

    async def _deliver(self, messages: list[dict[str, str]], close: bool) -> None:
        if not messages and not close:
            return
        headers = self.connection.client._auth_headers(self.connection.session_id)
        headers.update({
            "X-Proxy-Connection": self.connection.connection_id,
            "Content-Type": "application/json",
        })
        payload = json.dumps({"messages": messages, "close": close}).encode()
        if messages or close:
            self.connection.client.logger.debug(
                "Flushing upstream chunks=%d close=%s",
                len(messages),
                close,
                extra={"connection": self.connection.connection_id},
            )
        async with self.dispatch_lock:
            response: HTTPResponse | None = None
            try:
                response = await self._dispatch(payload, headers)
            except Exception as exc:
                if self.connection.client.keepalive_enabled() and not self.failed_keepalive:
                    self.connection.client.logger.warning(
                        f"Keep-alive send failed: {exc}; switching to fallback",
                        extra={"connection": self.connection.connection_id},
                    )
                    self.connection.client.disable_keepalive("upstream closed persistent channel")
                    self.failed_keepalive = True
                    response = await self._fallback(payload, headers)
                else:
                    raise
            if response.status != 200:
                raise HTTPError(
                    f"send failed with status {response.status}: {response.body.decode(errors='ignore')}"
                )
            self.connection.client.logger.debug(
                "Dispatched upstream batch chunks=%d",
                len(messages),
                extra={"connection": self.connection.connection_id},
            )
        if close:
            self._close_sent = True

    async def _dispatch(self, payload: bytes, headers: dict[str, str]) -> HTTPResponse:
        if self.failed_keepalive or not self.connection.client.keepalive_enabled():
            return await self.connection.client.http.request("POST", "/send.php", headers=headers, body=payload)
        pool = self.connection.client.keepalive_pool
        if not pool:
            return await self.connection.client.http.request("POST", "/send.php", headers=headers, body=payload)
        conn = await pool.acquire()
        try:
            response = await conn.request("POST", "/send.php", headers=headers, body=payload)
        except Exception:
            await conn.close()
            await pool.release(conn)
            raise
        if response.headers.get("connection") == "close":
            await conn.close()
        await pool.release(conn)
        return response

    async def _fallback(self, payload: bytes, headers: dict[str, str]) -> HTTPResponse:
        resp = await self.connection.client.http.request("POST", "/send.php", headers=headers, body=payload)
        if resp.status != 200:
            raise HTTPError(
                f"fallback send failed with status {resp.status}: {resp.body.decode(errors='ignore')}"
            )
        return resp

    async def wait_for_flush(self) -> None:
        await self.flush_event.wait()
