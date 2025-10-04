from __future__ import annotations

import asyncio
from dataclasses import dataclass
from typing import AsyncGenerator, Dict


@dataclass
class SSEEvent:
    event: str
    data: str


async def parse_sse(stream: AsyncGenerator[bytes, None]) -> AsyncGenerator[SSEEvent, None]:
    buffer = ""
    async for chunk in stream:
        buffer += chunk.decode(errors="ignore")
        while "\n\n" in buffer:
            raw, buffer = buffer.split("\n\n", 1)
            event_type = "message"
            data_lines = []
            for line in raw.splitlines():
                if line.startswith(":"):
                    continue
                if line.startswith("event:"):
                    event_type = line.split(":", 1)[1].strip()
                elif line.startswith("data:"):
                    data_lines.append(line.split(":", 1)[1].strip())
            yield SSEEvent(event=event_type, data="\n".join(data_lines))
    if buffer:
        data_lines = [line.split(":", 1)[1].strip() for line in buffer.splitlines() if line.startswith("data:")]
        if data_lines:
            yield SSEEvent(event="message", data="\n".join(data_lines))
