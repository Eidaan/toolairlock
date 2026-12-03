__version__ = "0.2.0"

USER_AGENT = f"toolairlock/{__version__} (+https://github.com/Eidaan/toolairlock)"
"""Sent on every outgoing HTTP request. Some CDNs (for example Cloudflare in front of Groq)
reject Python's default ``Python-urllib`` user agent with a 403."""
