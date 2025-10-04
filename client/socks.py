from __future__ import annotations

import asyncio
import ipaddress
import struct
import contextlib
from typing import Optional, Tuple

from .config import ClientConfig
from .proxy_client import ProxyClient


class SocksServer:
    def __init__(self, config: ClientConfig, proxy_client: ProxyClient) -> None:
        self.config = config
        self.proxy_client = proxy_client
        self.logger = proxy_client.logger
        self.server: Optional[asyncio.base_events.Server] = None
        self._client_tasks: set[asyncio.Task[None]] = set()

    async def start(self) -> None:
        self.server = await asyncio.start_server(self._client_connected, host=self.config.socks_host, port=self.config.socks_port)
        addr = self.server.sockets[0].getsockname() if self.server.sockets else "?"
        self.logger.info(f"SOCKS5 server listening on {addr}")

    async def serve_forever(self) -> None:
        if not self.server:
            await self.start()
        assert self.server
        async with self.server:
            await self.server.serve_forever()

    async def stop(self) -> None:
        if self.server:
            self.server.close()
            await self.server.wait_closed()
            self.server = None
        tasks = [task for task in list(self._client_tasks) if not task.done()]
        if tasks:
            for task in tasks:
                task.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)
        self._client_tasks.clear()

    async def _client_connected(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        task = asyncio.current_task()
        if task:
            self._client_tasks.add(task)  # track active client handlers for orderly shutdown
        try:
            await self._handle_client(reader, writer)
        finally:
            if task:
                self._client_tasks.discard(task)

    async def _handle_client(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        addr = writer.get_extra_info("peername")
        shutting_down = False
        try:
            await self._negotiate(reader, writer)
            await self._handle_request(reader, writer)
        except asyncio.IncompleteReadError:
            self.logger.debug(f"Client {addr} disconnected during negotiation")
        except asyncio.CancelledError:
            raise
        except GeneratorExit:
            shutting_down = True
            return
        except RuntimeError as exc:
            if "coroutine ignored GeneratorExit" in str(exc):
                shutting_down = True
                self.logger.debug(f"Client {addr} closed during shutdown")
            else:
                self.logger.error(f"Client error {addr}: {exc}")
                return
        except Exception as exc:
            self.logger.error(f"Client error {addr}: {exc}")
        finally:
            writer.close()
            with contextlib.suppress(Exception):
                await writer.wait_closed()

    async def _negotiate(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        header = await reader.readexactly(2)
        ver, nmethods = header
        if ver != 5:
            raise RuntimeError("Unsupported SOCKS version")
        methods = await reader.readexactly(nmethods)
        if 0 not in methods:
            writer.write(b"\x05\xff")
            await writer.drain()
            raise RuntimeError("No acceptable authentication method")
        writer.write(b"\x05\x00")
        await writer.drain()

    async def _handle_request(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        request = await reader.readexactly(4)
        ver, cmd, _, atyp = request
        if ver != 5:
            raise RuntimeError("Invalid request version")
        dest_host = ""
        if atyp == 1:
            dest_host = str(ipaddress.IPv4Address(await reader.readexactly(4)))
        elif atyp == 3:
            length = await reader.readexactly(1)
            dest_host = (await reader.readexactly(length[0])).decode()
        elif atyp == 4:
            dest_host = str(ipaddress.IPv6Address(await reader.readexactly(16)))
        else:
            raise RuntimeError("Unknown address type")
        dest_port = struct.unpack("!H", await reader.readexactly(2))[0]

        if cmd == 1:
            await self._handle_connect(reader, writer, dest_host, dest_port)
        elif cmd == 3:
            await self._handle_udp_associate(reader, writer, dest_host, dest_port)
        else:
            raise RuntimeError(f"Unsupported command {cmd}")

    async def _handle_connect(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter, host: str, port: int) -> None:
        proxy_conn = await self.proxy_client.open_connection(host, port, "tcp")
        await proxy_conn.start()
        reply = b"\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00"
        writer.write(reply)
        await writer.drain()
        self.logger.info(f"Proxy TCP connection established to {host}:{port}")
        send_task = asyncio.create_task(self._pipe_client_to_remote(reader, proxy_conn))
        recv_task = asyncio.create_task(self._pipe_remote_to_client(writer, proxy_conn))
        tasks = {send_task, recv_task}
        try:
            done, pending = await asyncio.wait(tasks, return_when=asyncio.FIRST_EXCEPTION)
            for task in done:
                with contextlib.suppress(Exception):
                    await task
            if pending:
                for task in pending:
                    task.cancel()
                with contextlib.suppress(Exception):
                    await asyncio.gather(*pending, return_exceptions=True)
        except Exception as exc:
            self.logger.warning(
                f"TCP tunnel ended with error: {exc}",
                extra={"target": f"{host}:{port}"},
            )
        finally:
            for task in tasks:
                if not task.done():
                    task.cancel()
            with contextlib.suppress(Exception):
                await asyncio.gather(*tasks, return_exceptions=True)
            with contextlib.suppress(Exception):
                await proxy_conn.close()

    async def _pipe_client_to_remote(self, reader: asyncio.StreamReader, connection) -> None:
        flush_task: Optional[asyncio.Task[None]] = None
        try:
            while True:
                data = await reader.read(4096)
                if not data:
                    break
                self.logger.debug(
                    "SOCKS upstream chunk bytes=%d preview=%s",
                    len(data),
                    data[:16].hex(),
                    extra={"target": f"{connection.target_host}:{connection.target_port}"},
                )
                await connection.send(data)
                if flush_task is None or flush_task.done():
                    flush_task = asyncio.create_task(connection.flush())
        finally:
            if flush_task:
                if flush_task.done():
                    exc = flush_task.exception()
                    if exc:
                        connection.client.logger.warning(
                            "Pending flush task failed",
                            extra={
                                "connection": connection.connection_id,
                                "error": str(exc),
                            },
                        )
                else:
                    try:
                        await flush_task
                    except Exception as exc:
                        connection.client.logger.warning(
                            "Pending flush task failed",
                            extra={
                                "connection": connection.connection_id,
                                "error": str(exc),
                            },
                        )
            try:
                await connection.flush(close=True)
            except Exception as exc:
                connection.client.logger.debug(
                    "Close flush failed",
                    extra={
                        "connection": connection.connection_id,
                        "error": str(exc),
                    },
                )

    async def _pipe_remote_to_client(self, writer: asyncio.StreamWriter, connection) -> None:
        try:
            while True:
                data = await connection.recv()
                if not data:
                    break
                self.logger.debug(
                    "SOCKS downstream chunk bytes=%d preview=%s",
                    len(data),
                    data[:16].hex(),
                    extra={"target": f"{connection.target_host}:{connection.target_port}"},
                )
                writer.write(data)
                await writer.drain()
        except EOFError:
            return
        except asyncio.CancelledError:
            return
        except Exception as exc:
            self.logger.debug(f"Remote->client pipe error: {exc}")

    async def _handle_udp_associate(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter, host: str, port: int) -> None:
        udp_transport, protocol = await asyncio.get_running_loop().create_datagram_endpoint(
            lambda: UDPRelay(self.proxy_client, self.logger),
            local_addr=(self.config.socks_host, 0),
        )
        local_addr = udp_transport.get_extra_info("sockname")
        ip = ipaddress.ip_address(local_addr[0]).packed
        port_bytes = struct.pack("!H", local_addr[1])
        reply = b"\x05\x00\x00\x01" + ip + port_bytes
        writer.write(reply)
        await writer.drain()
        self.logger.info(f"UDP associate ready on {local_addr}")
        try:
            await reader.read()
        finally:
            udp_transport.close()
            await protocol.wait_closed()


class UDPRelay(asyncio.DatagramProtocol):
    def __init__(self, proxy_client: ProxyClient, logger) -> None:
        self.proxy_client = proxy_client
        self.logger = logger
        self.transport: Optional[asyncio.transports.DatagramTransport] = None
        self.connection: Optional[object] = None
        self.loop = asyncio.get_event_loop()
        self.closed = self.loop.create_future()
        self.target: Optional[Tuple[str, int]] = None
        self.client_addr: Optional[Tuple[str, int]] = None
        self.receiver_task: Optional[asyncio.Task[None]] = None

    def connection_made(self, transport: asyncio.BaseTransport) -> None:
        self.transport = transport  # type: ignore[assignment]

    def datagram_received(self, data: bytes, addr) -> None:  # type: ignore[override]
        if len(data) < 10:
            return
        rsv, frag = data[:2], data[2]
        if rsv != b"\x00\x00" or frag != 0:
            return
        atyp = data[3]
        offset = 4
        if atyp == 1:
            host = str(ipaddress.IPv4Address(data[offset:offset + 4]))
            offset += 4
        elif atyp == 3:
            ln = data[offset]
            offset += 1
            host = data[offset:offset + ln].decode()
            offset += ln
        elif atyp == 4:
            host = str(ipaddress.IPv6Address(data[offset:offset + 16]))
            offset += 16
        else:
            return
        port = struct.unpack("!H", data[offset:offset + 2])[0]
        payload = data[offset + 2:]
        asyncio.create_task(self._forward_udp(host, port, payload, addr))

    async def _forward_udp(self, host: str, port: int, payload: bytes, addr) -> None:
        if not self.connection:
            self.connection = await self.proxy_client.open_connection(host, port, "udp")
            await self.connection.start()
            self.target = (host, port)
            self.client_addr = addr
            if not self.receiver_task:
                self.receiver_task = asyncio.create_task(self._receive_loop())
        if self.target != (host, port):
            self.logger.warning("UDP target change ignored", extra={"expected": self.target, "got": (host, port)})
            return
        await self.connection.send(payload)

    async def _receive_loop(self) -> None:
        assert self.connection
        while True:
            if not self.transport:
                break
            try:
                data = await self.connection.recv()
            except Exception as exc:
                self.logger.error(f"UDP receive error: {exc}")
                break
            if not data or not self.transport or not self.client_addr or not self.target:
                continue
            atyp = 1
            host_bytes = ipaddress.ip_address(self.target[0]).packed
            port_bytes = struct.pack("!H", self.target[1])
            header = b"\x00\x00\x00" + bytes([atyp]) + host_bytes + port_bytes
            self.transport.sendto(header + data, self.client_addr)

    def connection_lost(self, exc: Optional[Exception]) -> None:
        if self.receiver_task:
            self.receiver_task.cancel()
        if self.connection:
            asyncio.create_task(self.connection.close())
        if not self.closed.done():
            self.closed.set_result(True)

    async def wait_closed(self) -> None:
        await self.closed
