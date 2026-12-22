"""Parsers that normalize security logs."""

from app.parsers.auth_log import AuthLogParser
from app.parsers.linux_auth import LinuxAuthLogParser

__all__ = ["AuthLogParser", "LinuxAuthLogParser"]

