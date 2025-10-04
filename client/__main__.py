from __future__ import annotations

import argparse
import asyncio

from .config import ClientConfig, DEFAULT_CONFIG
from .logging_utils import setup_logging
from .proxy_client import ProxyClient
from .socks import SocksServer


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Hostroxy client")
    parser.add_argument("--base-url", help="Remote proxy https base URL")
    parser.add_argument("--secret", help="Shared secret for handshake")
    parser.add_argument("--socks-port", type=int, help="Local SOCKS5 port")
    parser.add_argument("--keepalive", action="store_true", help="Force keepalive mode")
    parser.add_argument("--no-keepalive", action="store_true", help="Disable keepalive")
    return parser.parse_args()


async def async_main() -> None:
    args = parse_args()
    cfg = ClientConfig(
        base_url=args.base_url or DEFAULT_CONFIG.base_url,
        shared_secret=args.secret or DEFAULT_CONFIG.shared_secret,
        socks_host=DEFAULT_CONFIG.socks_host,
        socks_port=args.socks_port or DEFAULT_CONFIG.socks_port,
        log_level=DEFAULT_CONFIG.log_level,
        keepalive=DEFAULT_CONFIG.keepalive if not (args.keepalive or args.no_keepalive) else args.keepalive,
        send_batch=DEFAULT_CONFIG.send_batch,
        send_interval=DEFAULT_CONFIG.send_interval,
        handshake_retry=DEFAULT_CONFIG.handshake_retry,
        timeout=DEFAULT_CONFIG.timeout,
        skip_verification=DEFAULT_CONFIG.skip_verification,
        receive_backlog=DEFAULT_CONFIG.receive_backlog,
    )
    if args.no_keepalive:
        cfg.keepalive = False
    logger = setup_logging(cfg.log_level)
    client = ProxyClient(cfg, logger)
    socks = SocksServer(cfg, client)
    await socks.start()
    try:
        await socks.serve_forever()
    except asyncio.CancelledError:
        pass
    finally:
        await socks.stop()


def main() -> None:
    asyncio.run(async_main())


if __name__ == "__main__":
    main()
