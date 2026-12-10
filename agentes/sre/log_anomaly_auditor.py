import os
import re
from typing import List, Tuple

_URL_CREDS_RE = re.compile(
    r"(?i)(\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp|ftp|https?)://[^:@/\s]+):([^@/\s]+)@"
)
_AUTH_HEADER_RE = re.compile(
    r"(?i)((?:proxy-)?authorization\s*[:=]\s*(?:basic|bearer)\s+)[A-Za-z0-9._~+/=-]{6,}"
)
_BEARER_RE = re.compile(r"(?i)(\b(?:bearer|basic)\s+)[A-Za-z0-9._~+/=-]{12,}")
_PROVIDER_TOKEN_RE = re.compile(
    r"\b(?:AKIA[0-9A-Z]{16}|ASIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{22,}"
    r"|sk-(?:ant-)?[A-Za-z0-9_-]{20,}|xox[baprs]-[A-Za-z0-9-]{10,}|glpat-[A-Za-z0-9_-]{20,})\b"
)
_KV_SECRET_RE = re.compile(
    r"(?i)(\b(?:api[_-]?key|secret|password|passwd|token|access[_-]?key|client[_-]?secret)\s*[:=]\s*['\"]?)([^\s'\",;&]+)"
)


def _redact_log_line(line: str) -> str:
    """Mask credentials, tokens and URL passwords before exposing a log snippet in reports."""
    redacted = _URL_CREDS_RE.sub(r"\1:***REDACTED***@", line)
    redacted = _AUTH_HEADER_RE.sub(r"\1***REDACTED***", redacted)
    redacted = _BEARER_RE.sub(r"\1***REDACTED***", redacted)
    redacted = _PROVIDER_TOKEN_RE.sub("***REDACTED***", redacted)
    redacted = _KV_SECRET_RE.sub(r"\1***REDACTED***", redacted)
    return redacted


class LogAnomalyAuditor:
    """
    Scans log files for incidents: uncaught exceptions, 5xx responses, authentication failures,
    memory exhaustion and connectivity errors. Each line is reported at most once, for the
    first pattern it matches.
    """

    ANOMALY_PATTERNS = [
        (r"(?i)Traceback \(most recent call last\)", "CRITICAL", "Uncaught exception (Traceback)."),
        (r"HTTP/\d\.\d\"?\s+5\d\d", "HIGH", "Internal server error response (HTTP 5xx)."),
        (r"(?i)(OutOfMemoryError|MemoryError|Out of memory)", "CRITICAL", "System memory exhausted (OOM)."),
        (r"(?i)(Authentication failed|Invalid password|Failed login)", "MEDIUM", "Failed authentication attempt or possible brute force."),
        (r"(?i)(ConnectionRefusedError|DatabaseConnectionError|TimeoutError)", "HIGH", "Connectivity failure or timeout reaching a database or external service.")
    ]

    @staticmethod
    def audit_log_file(filepath: str) -> List[Tuple[int, str, str, str]]:
        """
        Audit a log file. Returns (line, severity, description, snippet) tuples; snippets are
        redacted for secrets and truncated to 80 characters.
        """
        findings = []
        if not os.path.exists(filepath):
            return [(0, "ERROR", "N/A", f"Log file '{filepath}' not found.")]

        try:
            with open(filepath, "r", encoding="utf-8", errors="ignore") as f:
                for line_num, line in enumerate(f, 1):
                    line_str = line.strip()
                    if not line_str:
                        continue

                    for pattern, severity, description in LogAnomalyAuditor.ANOMALY_PATTERNS:
                        if re.search(pattern, line_str):
                            # Redact before slicing to 80 characters: connection strings and
                            # Authorization headers often appear near the start of failure lines
                            # and log snippets are written into shared HTML/SARIF reports.
                            safe_line = _redact_log_line(line_str)
                            masked_snippet = safe_line[:80] + "..." if len(safe_line) > 80 else safe_line
                            findings.append((line_num, severity, description, masked_snippet))
                            break
        except Exception as e:
            findings.append((0, "ERROR", "N/A", f"Could not process the log file: {str(e)}"))

        return findings
