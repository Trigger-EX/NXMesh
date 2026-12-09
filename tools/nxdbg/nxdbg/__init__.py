"""PC side of the nxdbg USB debug bridge (see sysmodule/nxdbg)."""

from .client import Client, NxdbgError, connect
from .protocol import parse_sequence, parse_buttons

__all__ = ["Client", "NxdbgError", "connect", "parse_sequence", "parse_buttons"]
