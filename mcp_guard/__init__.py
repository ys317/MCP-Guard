"""MCP-Guard: security proxy and audit gateway for MCP tool servers."""

from .gateway import MCPGuard
from .upstream import StdioUpstream, InProcessUpstream
from .approval import ApprovalAuthority

__all__ = ["MCPGuard", "StdioUpstream", "InProcessUpstream", "ApprovalAuthority"]
__version__ = "0.1.0"
