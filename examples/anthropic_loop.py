"""A minimal Anthropic tool-use loop behind toolairlock.

pip install anthropic
export ANTHROPIC_API_KEY=... ANTHROPIC_MODEL=<a tool-use model>
python examples/anthropic_loop.py
"""

from __future__ import annotations

import os

import anthropic
from tools import airlock

from toolairlock import spotlight_instructions
from toolairlock.adapters import ToolDispatcher, tool_definitions

client = anthropic.Anthropic()
dispatcher = ToolDispatcher(airlock, actor="support-bot")
messages: list[dict] = [{"role": "user", "content": "Order A-17 arrived broken. Refund it and tell the customer."}]

for _ in range(8):
    resp = client.messages.create(
        model=os.environ["ANTHROPIC_MODEL"],
        max_tokens=1024,
        system="You are a support agent. " + spotlight_instructions(),
        tools=tool_definitions(airlock, "anthropic"),
        messages=messages,
    )
    messages.append({"role": "assistant", "content": resp.content})
    uses = [b for b in resp.content if b.type == "tool_use"]
    if not uses:
        print("".join(b.text for b in resp.content if b.type == "text"))
        break
    messages.append({"role": "user", "content": [dispatcher.handle(u).as_anthropic_block() for u in uses]})
