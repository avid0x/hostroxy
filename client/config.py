from __future__ import annotations

import os
from dataclasses import dataclass


def env(key: str, default: str) -> str:
    return os.environ.get(key, default)


@dataclass
class ClientConfig:
    base_url: str = env("HOSTROXY_BASE_URL", "https://example.com")
    shared_secret: str = env("HOSTROXY_SHARED_SECRET", "change-me")
    socks_host: str = env("HOSTROXY_SOCKS_HOST", "127.0.0.1")
    socks_port: int = int(env("HOSTROXY_SOCKS_PORT", "1080"))
    log_level: str = env("HOSTROXY_LOG_LEVEL", "INFO")
    keepalive: bool = env("HOSTROXY_KEEPALIVE", "1") == "1"
    send_batch: int = int(env("HOSTROXY_SEND_BATCH", "8"))
    send_interval: float = float(env("HOSTROXY_SEND_INTERVAL", "0.05"))
    handshake_retry: int = int(env("HOSTROXY_HANDSHAKE_RETRY", "2"))
    timeout: float = float(env("HOSTROXY_TIMEOUT", "15"))
    skip_verification: bool = env("HOSTROXY_TLS_SKIP_VERIFY", "0") == "1"
    receive_backlog: int = int(env("HOSTROXY_RECEIVE_BACKLOG", "32"))
    keepalive_pool_size: int = int(env("HOSTROXY_KEEPALIVE_POOL", "4"))


DEFAULT_CONFIG = ClientConfig()
