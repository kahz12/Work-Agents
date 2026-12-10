import datetime
import json
import re
import uuid
from typing import Any, Dict, Optional, Set


class StructuredLogger:
    """
    Structured JSON log formatter. Each entry carries an ISO 8601 UTC timestamp, the service
    name, the level and a trace_id, and sensitive context keys are masked at any depth.
    """

    SENSITIVE_KEYS = {"password", "secret", "token", "authorization", "api_key"}
    _SENSITIVE_KEY_RE = re.compile(
        r"(?i)(?:api[_-]?key|secret|password|passwd|passphrase|token(?!i[sz])"
        r"|auth(?:orization|[_-]?(?:token|key|secret|code|header|pw|pass))(?![A-Za-z0-9])"
        r"|credential|access[_-]?key|client[_-]?secret|private[_-]?key|set[_-]?cookie|cookie)"
    )

    def __init__(self, service_name: str = "app-service"):
        self.service_name = service_name

    def _is_sensitive_key(self, key: Any) -> bool:
        key_str = str(key)
        return key_str.lower() in self.SENSITIVE_KEYS or bool(self._SENSITIVE_KEY_RE.search(key_str))

    def _mask_sensitive_data(self, data: Any, _seen: Optional[Set[int]] = None) -> Any:
        """Copy of data with sensitive key values replaced recursively, guarding against cycles."""
        if not isinstance(data, (dict, list)):
            return data
        seen = set() if _seen is None else _seen
        obj_id = id(data)
        if obj_id in seen:
            return "[CIRCULAR]"
        seen.add(obj_id)
        try:
            if isinstance(data, dict):
                masked = {}
                for k, v in data.items():
                    if self._is_sensitive_key(k):
                        masked[k] = "***MASKED***"
                    else:
                        masked[k] = self._mask_sensitive_data(v, seen)
                return masked
            return [self._mask_sensitive_data(item, seen) for item in data]
        finally:
            # Remove on unwind so only active ancestors count as cycles: a dict or list
            # referenced from two sibling keys is still serialised in both places.
            seen.remove(obj_id)

    def format_log(
        self,
        level: str,
        message: str,
        context: Optional[Dict[str, Any]] = None,
        trace_id: Optional[str] = None
    ) -> str:
        """
        Format one log entry as a JSON string. A fresh trace_id is generated when none is given.
        """
        now = datetime.datetime.now(datetime.timezone.utc).isoformat()
        log_entry = {
            "timestamp": now,
            "service": self.service_name,
            "level": level.upper(),
            "message": message,
            "trace_id": trace_id or str(uuid.uuid4()),
            "context": self._mask_sensitive_data(context or {})
        }
        return json.dumps(log_entry, default=str)

    def info(self, message: str, context: Optional[Dict[str, Any]] = None, trace_id: Optional[str] = None) -> str:
        return self.format_log("INFO", message, context, trace_id)

    def warning(self, message: str, context: Optional[Dict[str, Any]] = None, trace_id: Optional[str] = None) -> str:
        return self.format_log("WARN", message, context, trace_id)

    def error(self, message: str, context: Optional[Dict[str, Any]] = None, trace_id: Optional[str] = None) -> str:
        return self.format_log("ERROR", message, context, trace_id)

    def critical(self, message: str, context: Optional[Dict[str, Any]] = None, trace_id: Optional[str] = None) -> str:
        return self.format_log("CRITICAL", message, context, trace_id)
