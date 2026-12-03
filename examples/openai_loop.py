"""A minimal OpenAI tool-calling loop behind toolairlock.

pip install openai
export OPENAI_API_KEY=... OPENAI_MODEL=<a tool-calling model>
python examples/openai_loop.py
"""

from __future__ import annotations

import os

from openai import OpenAI
from tools import airlock

from toolairlock import spotlight_instructions
from toolairlock.adapters import ToolDispatcher, tool_definitions

client = OpenAI()
dispatcher = ToolDispatcher(airlock, actor="support-bot")
messages = [
    {"role": "system", "content": "You are a support agent. " + spotlight_instructions()},
    {"role": "user", "content": "Order A-17 arrived broken. Refund it and let the customer know."},
]

for _ in range(8):
    resp = client.chat.completions.create(
        model=os.environ["OPENAI_MODEL"], messages=messages, tools=tool_definitions(airlock, "openai")
    )
    msg = resp.choices[0].message
    messages.append(msg.model_dump(exclude_none=True))
    if not msg.tool_calls:
        print(msg.content)
        break
    for call in msg.tool_calls:
        messages.append(dispatcher.handle(call).as_openai_message())
