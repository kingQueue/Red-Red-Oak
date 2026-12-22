"""DELIBERATELY UNSAFE demo MCP client for `redredoak ai-audit`. Never run or copy this code."""
from anthropic import Anthropic
from mcp import StdioServerParameters

# MCP002: uvx with no version pin
fetch = StdioServerParameters(command="uvx", args=["mcp-server-fetch"])

client = Anthropic(timeout=30)


def ask(q: str):
    try:
        return client.beta.messages.create(
            model="claude-sonnet-4-5-20250929", max_tokens=512, temperature=0,
            messages=[{"role": "user", "content": f"<q>{q}</q>"}],
            # MCP003: plain HTTP remote server
            mcp_servers=[{"type": "url", "url": "http://tickets.example.org/mcp", "name": "tickets"}],
        )
    except Exception:
        return None
