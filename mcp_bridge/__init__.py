"""mcp_bridge — generic stdio MCP client.

One harness-side tool that lets ANY harness without native MCP support drive
ANY stdio MCP server over newline-delimited JSON-RPC 2.0.

The package is import-safe: importing it has no side effects. The CLI lives
in __main__.py and the console script.
"""

__version__ = "0.1.0"