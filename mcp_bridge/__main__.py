"""Console-script entry point for mcp-bridge.

Installed as the `mcp-bridge` command. Dispatches to bridge.main().
Also runnable as `python -m mcp_bridge`.
"""

import sys

from mcp_bridge.bridge import main


def cli() -> None:
    """Zero-arg console-script entry: reads sys.argv."""
    main(sys.argv)


if __name__ == "__main__":
    cli()