"""Normalize untrusted CSV and JSON authentication records."""

import csv
import io
import json
from dataclasses import dataclass, field
from datetime import datetime, timezone

from pydantic import ValidationError

from app.models.security_event import SecurityEvent

ALIASES = {
    "timestamp": ("timestamp", "time"),
    "username": ("username", "user"),
    "source_ip": ("source_ip", "src_ip", "ip"),
    "result": ("result", "status", "outcome"),
    "hostname": ("hostname",),
    "service": ("service",),
    "source_port": ("source_port",),
    "protocol": ("protocol",),
    "invalid_user": ("invalid_user",),
}
REQUIRED = ("timestamp", "username", "source_ip", "result")
DEFAULTS = {
    "hostname": "imported", "service": "auth-import", "source_port": 22,
    "protocol": "password", "invalid_user": False,
}
MAX_FIELD_LENGTH = 256
MAX_ERRORS = 20


class AuthLogFormatError(ValueError):
    """The file cannot be interpreted as the requested format."""


class AuthLogRowLimitError(ValueError):
    """The import contains too many data rows."""


@dataclass
class AuthLogParseResult:
    events: list[SecurityEvent] = field(default_factory=list)
    row_errors: list[dict] = field(default_factory=list)
    rows_received: int = 0
    rows_rejected: int = 0


class AuthLogParser:
    """Parse structured records, retaining only a bounded set of errors."""

    def __init__(self, max_rows: int) -> None:
        self.max_rows = max_rows

    def parse_csv(self, text: str) -> AuthLogParseResult:
        # The upload limit bounds the input; avoid csv's smaller default limit
        # so oversized fields can be reported as individual row errors.
        csv.field_size_limit(100 * 1024 * 1024)
        try:
            reader = csv.reader(io.StringIO(text, newline=""), strict=True)
            header = next(reader, None)
            if not header:
                raise AuthLogFormatError("CSV header row is required.")
            keys = [name.strip().lower() for name in header]
            if len(keys) != len(set(keys)):
                raise AuthLogFormatError("CSV header contains duplicate columns.")
            missing = [name for name in REQUIRED if not any(
                alias in keys for alias in ALIASES[name]
            )]
            if missing:
                raise AuthLogFormatError(
                    "CSV missing required columns: " + ", ".join(missing) + "."
                )
            result = AuthLogParseResult()
            for row in reader:
                if not row:
                    continue
                if len(row) != len(keys):
                    self._add(result, None, "column count does not match header")
                else:
                    self._add(result, dict(zip(keys, row, strict=True)))
            return result
        except csv.Error as error:
            raise AuthLogFormatError("Malformed CSV structure.") from error

    def parse_json(self, text: str) -> AuthLogParseResult:
        try:
            data = json.loads(text)
        except (ValueError, RecursionError) as error:
            raise AuthLogFormatError("Malformed JSON.") from error
        if isinstance(data, dict):
            data = data.get("events")
        if not isinstance(data, list):
            raise AuthLogFormatError(
                'JSON must be an array or an object with an "events" array.'
            )
        if len(data) > self.max_rows:
            raise AuthLogRowLimitError
        result = AuthLogParseResult()
        for row in data:
            self._add(result, row)
        return result

    def _add(self, result: AuthLogParseResult, row: object, error: str = "") -> None:
        result.rows_received += 1
        if result.rows_received > self.max_rows:
            raise AuthLogRowLimitError
        try:
            if error:
                raise ValueError(error)
            result.events.append(self._event(row))
        except (TypeError, ValueError, ValidationError) as exc:
            result.rows_rejected += 1
            if len(result.row_errors) < MAX_ERRORS:
                result.row_errors.append({
                    "row": result.rows_received,
                    "error": str(exc)[:160],
                })

    @staticmethod
    def _event(row: object) -> SecurityEvent:
        if not isinstance(row, dict):
            raise TypeError("row must be an object")
        normalized = {str(key).strip().lower(): value for key, value in row.items()}
        values = {}
        for name, aliases in ALIASES.items():
            value = next((normalized[a] for a in aliases if a in normalized), None)
            if value is None or value == "":
                if name in REQUIRED:
                    raise ValueError(f"missing {name}")
                value = DEFAULTS[name]
            if isinstance(value, str):
                if len(value) > MAX_FIELD_LENGTH:
                    raise ValueError(f"{name} exceeds {MAX_FIELD_LENGTH} characters")
                value = value.strip()
            values[name] = value
        if not isinstance(values["timestamp"], str):
            raise TypeError("invalid timestamp")
        try:
            timestamp = datetime.fromisoformat(values["timestamp"].replace("Z", "+00:00"))
            values["timestamp"] = timestamp.replace(tzinfo=timezone.utc) if timestamp.tzinfo is None else timestamp
        except ValueError as error:
            raise ValueError("invalid timestamp") from error
        result = values["result"]
        if not isinstance(result, str):
            raise TypeError("invalid result")
        result = result.lower()
        if result in {"success", "accepted", "ok"}:
            values["result"] = "success"
        elif result in {"failure", "failed", "denied"}:
            values["result"] = "failure"
        else:
            raise ValueError("invalid result")
        values["raw_message"] = json.dumps(
            {"result": values["result"], "username": values["username"],
             "source_ip": values["source_ip"]}, ensure_ascii=True, default=str
        )[:512]
        try:
            return SecurityEvent(**values)
        except ValidationError as error:
            name = str(error.errors()[0]["loc"][0])
            raise ValueError(f"invalid {name}") from error
