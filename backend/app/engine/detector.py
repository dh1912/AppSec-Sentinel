import asyncio
import html
import ipaddress
import json
import logging
import posixpath
import re
import time
import unicodedata
import urllib.parse
import uuid
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from types import SimpleNamespace
from typing import Any

import redis.asyncio as redis
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.core.db import AttackEventModel, DetectionRuleModel
from app.core.security import redact_sensitive_text
from app.engine.ml_classifier import MlClassifier, get_ml_classifier

logger = logging.getLogger("appsec.detector")

RULES_CACHE_TTL_SECONDS = 5.0
_rules_cache_data: dict[str, DetectionRuleModel] | None = None
_rules_cache_expires_at: float = 0.0

DEFAULT_ANOMALY_THRESHOLD = 5

# Trường thường chứa URL mục tiêu cho SSRF (tránh false positive trên trường văn bản tự do như text/comment/note)
SSRF_URL_PARAM_NAMES = frozenset(
    {
        "u",
        "url",
        "uri",
        "target",
        "webhook",
        "callback",
        "fetch",
        "dest",
        "destination",
        "next",
        "redirect",
        "redirect_uri",
        "return_url",
        "endpoint",
        "proxy",
        "src",
        "href",
        "link",
        "feed",
    }
)

COMMAND_PARAM_NAMES = frozenset({"cmd", "exec", "command", "host", "ip", "ping", "arg", "args", "shell", "run"})

DANGEROUS_SSRF_SCHEMES = frozenset({"gopher", "file", "dict", "ldap", "ftp"})

MAX_JSON_NESTING_DEPTH = 200
MAX_JSON_NODES = 20000
MAX_JSON_TOTAL_TEXT = 262144

SECURITY_INSPECTED_HEADERS = ("user-agent", "referer", "cookie", "x-forwarded-host")

_UNICODE_ESCAPE_RE = re.compile(r"\\u([0-9a-fA-F]{4})")
_HEX_ESCAPE_RE = re.compile(r"\\x([0-9a-fA-F]{2})")
_MYSQL_VERSION_COMMENT_RE = re.compile(r"/\*!\d*\s*([^*/]{1,128}?)\s*\*/")
_INLINE_COMMENT_RE = re.compile(r"/\*[^*]{0,256}(?:\*(?!/)[^*]{0,256})*\*/")
_ANY_SCHEME_URL_RE = re.compile(
    r"(https?|gopher|file|dict|ldap|ftp)://(?:([^\s/@?#\"'<>]+)@)?(\[[^\]]+\]|[^/:?#\s\"'<>\\]{0,253})(?::\d{1,5})?([^\s\"'<>]*)",
    re.IGNORECASE,
)
_KV_URL_CONTEXT_RE = re.compile(
    r"(?:^|[?&,\s{\"'])([a-zA-Z_][a-zA-Z0-9_-]{0,31})\s*[\"']?\s*[:=]\s*[\"']?((?:https?|gopher|file|dict|ldap|ftp)://[^\s\"',}]+)",
    re.IGNORECASE,
)
_LOG4J_LOOKUP_RE = re.compile(
    r"\$\{\s*(?:(?:lower|upper)\s*:\s*([^${}]{1,16})|[^${}]*:-([^${}]{1,16}))\s*\}",
    re.IGNORECASE,
)
_REBINDING_SUFFIXES = (".nip.io", ".sslip.io", ".localtest.me", ".xip.io")
_NOSQLI_OPERATORS = frozenset(
    {"$ne", "$gt", "$gte", "$lt", "$lte", "$in", "$nin", "$where", "$regex", "$exists"}
)
_JS_CONTROL_WS_RE = re.compile(r"j[\s\x00-\x1f]*a[\s\x00-\x1f]*v[\s\x00-\x1f]*a[\s\x00-\x1f]*s[\s\x00-\x1f]*c[\s\x00-\x1f]*r[\s\x00-\x1f]*i[\s\x00-\x1f]*p[\s\x00-\x1f]*t[\s\x00-\x1f]*:", re.IGNORECASE)
_NOSQLI_RAW_RE = re.compile(
    r"(?:[\"']?\$(?:ne|gt|gte|lt|lte|in|nin|where|regex|exists)[\"']?\s*:|"
    r"\[\s*\$(?:ne|gt|gte|lt|lte|in|nin|where|regex|exists)\s*\]\s*=)",
    re.IGNORECASE,
)
_SSTI_SCORED_PATTERNS: list[tuple[str, re.Pattern[str], int]] = [
    (
        "Jinja2/Twig SSTI Probe",
        re.compile(r"\{\{[^{}]{0,256}(?:__class__|__mro__|__subclasses__|__globals__|__builtins__|__dict__|config\b|cycler\b|lipsum\b|self\.__init__|request\.application)[^{}]{0,256}\}\}", re.IGNORECASE),
        6,
    ),
    (
        "Jinja2/Twig Block Directive Probe",
        re.compile(r"\{%\s*(?:(?:import|from\s+\w+\s+import|include|extends)\b|set\s+[a-z_]\w*\s*=)[^%]{0,160}%\}", re.IGNORECASE),
        5,
    ),
    (
        "SpEL/EL/OGNL SSTI Probe",
        re.compile(r"(?:\$\{|\#\{)[^{}]{0,256}(?:Runtime|getRuntime|ProcessBuilder|T\s*\(\s*java\.|eval\s*\(|exec\s*\()[^{}]{0,256}\}", re.IGNORECASE),
        6,
    ),
    (
        "ERB SSTI Probe",
        re.compile(r"<%=[ \t]*(?:system|exec|eval|`|\d+\s*\*\s*\d+|File\.read)", re.IGNORECASE),
        6,
    ),
    (
        "Template Arithmetic Expression",
        re.compile(r"(?:\{\{|\$\{)\s*\d+\s*\*\s*(?:\d+|'\d+'|\"\d+\")\s*(?:\}\}|\})", re.IGNORECASE),
        5,
    ),
]


def invalidate_rules_cache() -> None:
    global _rules_cache_data, _rules_cache_expires_at
    _rules_cache_data = None
    _rules_cache_expires_at = 0.0


# Mỗi chữ ký là tuple (label, compiled_regex, score)
# Chữ ký mạnh (>= 5 điểm) chặn ngay; chữ ký yếu/ngữ cảnh (2-3 điểm) chỉ kích hoạt khi cộng dồn đủ ngưỡng rule.
SQLI_SCORED_PATTERNS: list[tuple[str, re.Pattern[str], int]] = [
    (
        "UNION SELECT",
        re.compile(
            r"(?:\bunion\s+(?:all\s+)?select\s+(?:\*|null\b|@@\w+|\d+|['\"\w.]+\s*,|\(\s*select\b)"
            r"|\bunion\s*(?:all\s*)?\(\s*select\b"
            r"|['\")\d]\s*union\s+(?:all\s+)?select\b"
            r"|\bunion\s+(?:all\s+)?select\b[^;\n]{0,120}\bfrom\b)",
            re.IGNORECASE,
        ),
        6,
    ),
    (
        "SQL ORDER BY Comment Probe",
        re.compile(r"\border\s+by\s+\d{1,3}\s*(?:--(?:\s|$|[^a-zA-Z0-9])|#(?:\s|$))", re.IGNORECASE),
        5,
    ),
    (
        "Boolean / Arithmetic Tautology",
        re.compile(
            r"(?:['\"]\s*(?:or|and)\s+\(?\s*['\"]{0,2}[a-z0-9_]+['\"]{0,2}\s*=\s*['\"]{0,2}[a-z0-9_]+['\"]{0,2}\s*\)?"
            r"|(?:['\")]|\b\d+\b)\s*(?:or|and)\s+(\d{1,10})\s*=\s*\1\b(?=\s*(?:--|#|$|;|['\")]))"
            r"|\b(?:or|and)\s+'([^']{1,32})'\s*=\s*'\2'"
            r"|(?:^|[\s'\"();,/])(?:or|and)\s+\(?\s*['\"]{1,2}([a-z0-9_]{1,16})['\"]{1,2}\s*=\s*['\"]{1,2}\3['\"]{0,2}\s*\)?(?=\s*(?:--|#|$|;|['\")]))"
            r"|(?:^|[\s'\"();,/])(?:or)\s+(\d{1,6})\s*=\s*\4(?=\s*(?:--|#|$|;|['\")]|\bor\b))"
            r"|(?:^|[\s'\"();,/])(?:or)\s+([a-z])\s*=\s*\5(?=\s*(?:--|#|$|;|['\")]))"
            r"|(?:^|[\s'\"();,/])(?:or)\s+(\d{1,6})\s*>\s*(\d{1,6})(?=\s*(?:--|#|$|;|['\")]))"
            r"|(?:^|[\s'\"();,/])(?:or)\s+''\s*=\s*'(?=\s*(?:--|#|$|;)))",
            re.IGNORECASE,
        ),
        5,
    ),
    (
        "Error-Based / Metadata SQLi",
        re.compile(
            r"\b(?:extractvalue|updatexml|load_file|benchmark)\s*\("
            r"|\binformation_schema\b"
            r"|(?:\bexec(?:ute)?\s+(?:master\.{1,2}\s*)?xp_cmdshell\b|\bxp_cmdshell\s*\()"
            r"|(?:\bexec(?:ute)?\s+sp_executesql\b|\bsp_executesql\s+n?')"
            r"|\butl_http\.request\s*\("
            r"|\|\|\s*utl_http\.request\b"
            r"|\bexecute\s+immediate\s+['\"]"
            r"|\bdeclare\s+@[a-z_][a-z0-9_]*\s+(?:n?var)?char\b",
            re.IGNORECASE,
        ),
        6,
    ),
    (
        "Stacked Query",
        re.compile(
            r"(?:;\s*(?:select\s+(?:\*|null\b|\d+|pg_sleep\s*\(|sleep\s*\(|@@|version\s*\(|[a-z_][a-z0-9_]*\s+from\b)"
            r"|drop\s+(?:table|database|schema|view|index|user)\b"
            r"|delete\s+from\b"
            r"|insert\s+into\b"
            r"|update\s+[a-z_][a-z0-9_]*\s+set\b"
            r"|(?:exec|execute)\s+(?:sp_|xp_|immediate\b|\w+\s*\())"
            r"|['\")]\s*;\s*(?:select|drop|delete|update|insert|exec|execute)\b)",
            re.IGNORECASE,
        ),
        6,
    ),
    (
        "SQL Quote + Comment Termination",
        re.compile(r"['\"]\s*;?\s*(?:--(?:\s|$|[^a-zA-Z0-9])|#(?:\s|$))"),
        5,
    ),
    (
        "Time-Based Blind SQLi",
        re.compile(r"\b(?:sleep|pg_sleep)\s*\(|\bwaitfor\s+delay\b", re.IGNORECASE),
        6,
    ),
    (
        "SQL Subquery Injection",
        re.compile(
            r"(?:\b(?:and|or)\b\s+(?:\d+\s+in\s*)?\(\s*select\b\s+(?:(?:\*|\d+|null\b|count\s*\([^)]{0,64}\))\s+from\s+(?!(?:the|your|our|this|a|an)\b)[a-z_][a-z0-9_.]*"
            r"|(?:distinct\s+)?[a-z_][a-z0-9_.]*(?:\s*,\s*[a-z_][a-z0-9_.]*)*\s+from\s+(?!(?:the|your|our|this|a|an)\b)[a-z_][a-z0-9_.]*(?:\s+(?:where|limit|offset|order\s+by|group\s+by)\b|\s*\)\s*(?:=|>|<|!=|<>|--|#)))"
            r"|(?:\|\||['\"])\s*\(\s*select\b[^)]{0,200}\bfrom\s+(?!(?:the|your|our|this|a|an)\b)[a-z_][a-z0-9_.]*)",
            re.IGNORECASE,
        ),
        5,
    ),
    ("Weak UNION SELECT", re.compile(r"\bunion\s+(?:all\s+)?select\b", re.IGNORECASE), 2),
    (
        "Contextual SQL Comment (--)",
        re.compile(r"['\")][^\n]{0,64}--(?:\s|$)"),
        3,
    ),
    (
        "Hex Literal in SQL Context",
        re.compile(r"(?:\b(?:select|union|where|and|or|concat)\b[^;\n]{0,64}0x[0-9a-f]{4,})", re.IGNORECASE),
        3,
    ),
    (
        "Weak Inline SQL Comment",
        re.compile(r"/\*[^*]{0,128}\*/"),
        2,
    ),
]

XSS_SCORED_PATTERNS: list[tuple[str, re.Pattern[str], int]] = [
    ("<script> tag", re.compile(r"<\s*script\b[^<>]{0,512}>", re.IGNORECASE), 6),
    (
        "HTML Tag Event Handler",
        re.compile(r"<\s*[a-z][^<>]{0,511}[\s/\"']on[a-z]{3,32}\s*=", re.IGNORECASE),
        6,
    ),
    (
        "Inline Event Handler",
        re.compile(
            r"(?:^|[\s\"'/;])on(?:error|load|mouseover|focus|click|toggle|input|submit|animationstart|pageshow|pointerenter)\s*=",
            re.IGNORECASE,
        ),
        5,
    ),
    ("iframe srcdoc XSS", re.compile(r"<\s*iframe\b[^<>]{0,512}\bsrcdoc\s*=", re.IGNORECASE), 6),
    (
        "<style> CSS XSS",
        re.compile(
            r"<\s*style\b[^<>]{0,256}>[^<]{0,1024}(?:@import\b|@im\\port\b|expression\s*\(|-moz-binding\s*:|url\s*\(\s*[\"']?\s*javascript\s*:)"
            r"|style\s*=\s*[\"'][^\"']{0,256}(?:expression\s*\(|-moz-binding\s*:)",
            re.IGNORECASE,
        ),
        6,
    ),
    (
        "Dangerous Scriptable Tag Attribute",
        re.compile(
            r"<\s*(?:layer|object)\b[^<>]{0,256}\b(?:src|data)\s*=",
            re.IGNORECASE,
        ),
        5,
    ),
    ("UTF-7 Script XSS", re.compile(r"\+ADw-\s*script\b", re.IGNORECASE), 6),
    ("data:text/html URI", re.compile(r"data\s*:\s*text/html\b", re.IGNORECASE), 6),
    (
        "javascript: URI in Attribute/Call",
        re.compile(
            r"(?:(?:href|src|action|formaction|next|url|redirect)\s*=\s*[\"']?\s*(?:javascript|vbscript|livescript|mocha)\s*:|javascript\s*:\s*[a-zA-Z_$][\w$.]{0,64}\s*\()",
            re.IGNORECASE,
        ),
        5,
    ),
    (
        "Weak javascript: Scheme",
        re.compile(r"\bjavascript\s*:(?=\S)", re.IGNORECASE),
        2,
    ),
]

CMDI_SCORED_PATTERNS: list[tuple[str, re.Pattern[str], int]] = [
    ("JNDI / Log4Shell Injection", re.compile(r"\$\{\s*jndi\s*:", re.IGNORECASE), 6),
    (
        "Shell Command Substitution / Pipe / Newline",
        re.compile(
            r"(?:\$\(|[\r\n])\s*(?:echo|printf|cat|ls|id|whoami|uname|pwd|nc|ncat|bash|sh|curl|wget|python[23]?|perl|php|ping|env|printenv|nslookup|dig|powershell|cmd\s+/c|certutil|bitsadmin)\b(?=$|\s|[;|&<>\)`])"
            r"|(?:;|\|\||\|(?!\|)|&&|[\r\n])\s*[^;\n]{0,40}\$\(\(\s*\d+\s*[+\-*/]\s*\d+\s*\)\)"
            r"|(?:\|\||\|(?!\|)|&&)\s*(?:cat|ls|id|whoami|uname|pwd|nc|ncat|bash|sh|curl|wget|python[23]?|perl|php|ping|env|printenv|nslookup|dig|powershell|cmd\s+/c|certutil|bitsadmin)\b(?=$|\s|[;|&<>\)`])"
            r"|\s&\s*(?:powershell|cmd\s+/c|certutil|bitsadmin|nslookup|dig|whoami|curl|wget)\b(?=$|\s|[;|&<>\)`])"
            r"|;\s*(?:whoami|uname|nc|ncat|bash|sh|curl|wget|python[23]?|perl|php|nslookup|dig|powershell|cmd\s+/c|certutil|bitsadmin)\b(?=$|\s|[;|&<>\)`])"
            r"|;(?:id|env|pwd|ls|cat)\b(?=$|\s|[;|&<>\)`\$\{])"
            r"|;\s*(?:id|env|pwd|ls|cat)(?=$|\s*[;|&<>\)`\$\{])",
            re.IGNORECASE,
        ),
        6,
    ),
    (
        "Shell IFS / Brace Obfuscation",
        re.compile(
            r"\b(?:cat|head|tail|more|less|ls|curl|wget|bash|sh)\$\{IFS\}"
            r"|\{\s*(?:cat|head|tail|ls|curl|wget|bash|sh)\s*,[^\}\n]{1,128}\}",
            re.IGNORECASE,
        ),
        6,
    ),
    (
        "Dangerous Backtick Command",
        re.compile(
            r"`\s*(?:(?:id|whoami)\b|(?:rm|wget|curl|cat|nc|ncat|bash|sh|powershell|cmd|nslookup|dig|certutil|bitsadmin)\s+[^`\n]{1,128})\s*`",
            re.IGNORECASE,
        ),
        6,
    ),
    (
        "System File Read Command",
        re.compile(r"\b(?:cat|head|tail|more|less)\s+/(?:etc/(?:passwd|shadow|hosts|sudoers)|proc/)", re.IGNORECASE),
        6,
    ),
    (
        "Weak Inline Backtick Command",
        re.compile(r"`[^`\n]{1,64}`"),
        1,
    ),
    (
        "Contextual Semicolon Command",
        re.compile(r";\s*[a-zA-Z_./-]{2,32}(?:$|\s*[;|&])"),
        2,
    ),
]

_CMDI_PARAM_SHELL_RE = re.compile(
    r"(?:(?:;|\|\||\|(?!\|)|&&)\s*(?:cat|ls|id|whoami|uname|pwd|nc|ncat|bash|sh|curl|wget|python[23]?|perl|php|ping|env|printenv|nslookup|dig|powershell|cmd\s+/c|certutil|bitsadmin)\b"
    r"|`\s*(?:rm|cat|ls|id|whoami|uname|pwd|nc|ncat|bash|sh|curl|wget|python[23]?|perl|php|ping|env|printenv|nslookup|dig|powershell|cmd|certutil|bitsadmin)(?:\s+[^`]+)?\s*`)",
    re.IGNORECASE,
)

_COMMAND_PARAM_KV_RE = re.compile(
    r"(?:^|[?&])(?:cmd|exec|command|host|ip|ping|arg|args|shell|run)=([^&\s]+(?:[ \t]+[^&\n]+)*)",
    re.IGNORECASE,
)

PATH_TRAVERSAL_SCORED_PATTERNS: list[tuple[str, re.Pattern[str], int]] = [
    (
        "Multi-Segment Traversal (../../)",
        re.compile(
            r"(?:\.{2,}(?:;[^/?&\s\\]{0,32})?[/\\]+){2,}|(?:(?:%[/\\]|[/\\]+)\.{2,}(?:;[^/?&\s\\]{0,32})?){2,}",
            re.IGNORECASE,
        ),
        5,
    ),
    (
        "Sensitive Host File Probe",
        re.compile(
            r"(?:/|\\)(?:etc[/\\](?:passwd|shadow|hosts|sudoers|issue)|proc[/\\]self[/\\]|proc[/\\]\d+[/\\](?:environ|cmdline|mem|fd|maps|status)|root[/\\]\.ssh|windows[/\\](?:win\.ini|system32)|boot[/\\]grub[/\\]grub\.conf|inetpub[/\\]wwwroot[/\\]global\.asa)"
            r"|(?<!~)(?:^|[/\\])\.(?:bash_history|bash_profile|bashrc)(?=$|[/?&\"'#\s,;])"
            r"|\.git[/\\]config\b"
            r"|\b(?:web\.config|boot\.ini)\b",
            re.IGNORECASE,
        ),
        6,
    ),
    (
        "Single Directory Traversal (../)",
        re.compile(r"(?:^|[/?&=\\ \t'\"])\.\.(?:;[^/?&\s\\]{0,32})?[/\\]"),
        2,
    ),
]

SSRF_STRONG_PATTERNS: list[tuple[str, re.Pattern[str], int]] = [
    (
        "Cloud Metadata SSRF (169.254.169.254)",
        re.compile(
            r"https?://(?:169\.254\.169\.254|metadata\.google\.internal)\.?(?=$|[:/?#\s\"'<>\\])",
            re.IGNORECASE,
        ),
        6,
    ),
]


@dataclass
class HttpLogInput:
    source_ip: str
    method: str
    endpoint: str
    payload: str
    status_code: int = 200
    origin: str = "External"
    headers: dict[str, str] | None = None


@dataclass
class DetectionResult:
    event_code: str
    occurred_at: str
    source_ip: str
    origin: str
    method: str
    endpoint: str
    attack_type: str
    severity: str
    rule_id: str
    rule_name: str
    payload: str
    matched_pattern: str
    status: str
    auto_blocked: bool
    ttl_minutes: int
    should_auto_block: bool = False
    should_block_request: bool = False
    rule_mode: str = "enforce"
    score: int = 0
    detection_source: str = "rule"
    ml_score: float | None = None

    def to_dict(self) -> dict:
        data = asdict(self)
        data.pop("should_auto_block", None)
        data.pop("should_block_request", None)
        return data


def _decode_unicode_and_hex_escapes(text: str) -> str:
    if "\\" not in text:
        return text
    out = _UNICODE_ESCAPE_RE.sub(lambda m: chr(int(m.group(1), 16)), text)
    out = _HEX_ESCAPE_RE.sub(lambda m: chr(int(m.group(1), 16)), out)
    return out


_JSON_STRUCT_TOKEN_RE = re.compile(r'\\.|["{}\[\]]')


def _check_json_nesting_depth(raw: str, max_depth: int = MAX_JSON_NESTING_DEPTH) -> bool:
    """Kiểm tra độ sâu lồng JSON ngoài chuỗi nhằm tránh RecursionError với đường dẫn nhanh ở tầng C."""
    if raw.count("{") + raw.count("[") <= max_depth:
        return False
    depth = 0
    in_string = False
    for match in _JSON_STRUCT_TOKEN_RE.finditer(raw):
        tok = match.group(0)
        if in_string:
            if tok == '"':
                in_string = False
            continue
        if tok == '"':
            in_string = True
        elif tok in ("{", "["):
            depth += 1
            if depth > max_depth:
                return True
        elif tok in ("}", "]"):
            if depth > 0:
                depth -= 1
    return False


def _flatten_json_values(
    obj: object,
    max_nodes: int = MAX_JSON_NODES,
    max_total_chars: int = MAX_JSON_TOTAL_TEXT,
) -> tuple[list[tuple[str, str]], bool]:
    """Làm phẳng JSON bằng stack lặp tường minh (không đệ quy), giới hạn số nút và tổng độ dài."""
    items: list[tuple[str, str]] = []
    stack: list[tuple[str, object]] = [("", obj)]
    seen_nodes = 0
    total_chars = 0
    truncated = False
    while stack:
        prefix, current = stack.pop()
        seen_nodes += 1
        if seen_nodes > max_nodes or total_chars > max_total_chars:
            truncated = True
            break
        if isinstance(current, dict):
            for k, v in reversed(list(current.items())):
                key_str = str(k)
                if key_str:
                    total_chars += len(key_str)
                    if total_chars > max_total_chars:
                        truncated = True
                        break
                    items.append((key_str, ""))
                stack.append((key_str, v))
            if truncated:
                break
        elif isinstance(current, list):
            for v in reversed(current):
                stack.append((prefix, v))
        elif isinstance(current, str):
            total_chars += len(current)
            if total_chars > max_total_chars:
                truncated = True
                remaining = max(0, max_total_chars - (total_chars - len(current)))
                if remaining > 0:
                    items.append((prefix, current[:remaining]))
                break
            items.append((prefix, current))
        elif isinstance(current, (int, float, bool)):
            val_str = str(current)
            total_chars += len(val_str)
            if total_chars > max_total_chars:
                truncated = True
                break
            items.append((prefix, val_str))
    return items, truncated


def _parse_int_ip_part(part: str) -> int | None:
    if not part:
        return None
    low = part.lower()
    if low.startswith("0x"):
        if len(low) <= 2 or not all(c in "0123456789abcdef" for c in low[2:]):
            return None
        return int(low, 16)
    if len(low) > 1 and low.startswith("0"):
        if not all(c in "01234567" for c in low[1:]):
            return None
        return int(low, 8)
    if not low.isdigit():
        return None
    return int(low, 10)


def _parse_obfuscated_ip(host: str) -> tuple[ipaddress.IPv4Address | ipaddress.IPv6Address | None, bool]:
    """Chuẩn hóa hostname IP (thập phân 2130706433, hex 0x7f000001, bát phân 017700000001, rút gọn 127.1, IPv6-mapped)."""
    clean = host.strip().strip("[]").lower().rstrip(".")
    if not clean:
        return None, False

    # Dạng số nguyên 32-bit đơn (http://2130706433/, http://0x7f000001/, http://017700000001/)
    if "." not in clean and ":" not in clean:
        num = _parse_int_ip_part(clean)
        if num is not None and 0 <= num <= 0xFFFFFFFF:
            return ipaddress.IPv4Address(num), True
        return None, False

    # Dạng chấm POSIX inet_aton (2, 3, hoặc 4 phần: 127.1, 127.0.1, 0177.0.0.1, 0x7f.0.0.1)
    if "." in clean and ":" not in clean:
        parts = clean.split(".")
        if len(parts) in (2, 3, 4):
            parsed_parts = [_parse_int_ip_part(p) for p in parts]
            if all(v is not None for v in parsed_parts):
                vals = [int(v) for v in parsed_parts if v is not None]
                was_obf = len(parts) < 4 or any(
                    p.startswith("0x") or (len(p) > 1 and p.startswith("0")) for p in parts
                )
                if len(vals) == 4 and all(0 <= v <= 255 for v in vals):
                    return ipaddress.IPv4Address(bytes(vals)), was_obf
                if len(vals) == 3 and 0 <= vals[0] <= 255 and 0 <= vals[1] <= 255 and 0 <= vals[2] <= 0xFFFF:
                    packed = (vals[0] << 24) | (vals[1] << 16) | vals[2]
                    return ipaddress.IPv4Address(packed), True
                if len(vals) == 2 and 0 <= vals[0] <= 255 and 0 <= vals[1] <= 0xFFFFFF:
                    packed = (vals[0] << 24) | vals[1]
                    return ipaddress.IPv4Address(packed), True

    try:
        ip_obj = ipaddress.ip_address(clean)
        if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
            return ip_obj.ipv4_mapped, True
        return ip_obj, False
    except ValueError:
        return None, False


def _is_internal_ip_obj(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    return bool(ip_obj.is_loopback or ip_obj.is_link_local or ip_obj.is_private or ip_obj.is_unspecified)


def _is_rebinding_internal_host(host: str) -> bool:
    low = host.strip().strip("[]").lower().rstrip(".")
    if not low:
        return False
    if low == "localtest.me":
        return True
    for suffix in _REBINDING_SUFFIXES:
        if low.endswith(suffix):
            prefix = low[: -len(suffix)]
            if suffix == ".localtest.me":
                return True
            ip_obj, _ = _parse_obfuscated_ip(prefix.split(".")[-1] if "-" not in prefix else prefix)
            if ip_obj is not None and _is_internal_ip_obj(ip_obj):
                return True
            parts = prefix.split(".")
            if len(parts) >= 4:
                ip_obj2, _ = _parse_obfuscated_ip(".".join(parts[-4:]))
                if ip_obj2 is not None and _is_internal_ip_obj(ip_obj2):
                    return True
            if "-" in prefix:
                dash_parts = prefix.split("-")
                if len(dash_parts) >= 4:
                    ip_obj3, _ = _parse_obfuscated_ip(".".join(dash_parts[-4:]))
                    if ip_obj3 is not None and _is_internal_ip_obj(ip_obj3):
                        return True
    return False


def _collapse_log4j_lookups(text: str) -> str:
    if "${" not in text:
        return text
    cur = text
    for _ in range(4):
        nxt = _LOG4J_LOOKUP_RE.sub(lambda m: m.group(1) or m.group(2) or "", cur)
        if nxt == cur:
            break
        cur = nxt
    return cur


def _unescape_html_bounded(text: str, max_layers: int = 3) -> str:
    cur = text
    for _ in range(max_layers):
        if "&" not in cur:
            break
        nxt = html.unescape(cur)
        if nxt == cur:
            break
        cur = nxt
    return cur


class DetectionEngine:
    """Detection Engine: chuẩn hóa JSON/URL/escape đa tầng, chấm điểm anomaly & Sliding Window Redis ZSET."""

    def __init__(self, redis_client: redis.Redis, ml_classifier: MlClassifier | None = None):
        self.redis = redis_client
        self._ml_classifier = ml_classifier

    @staticmethod
    def _url_decode_bounded(raw_text: str, *, plus_as_space: bool = False) -> str:
        current = raw_text or ""
        if "%" not in current and (not plus_as_space or "+" not in current):
            return current
        decoder = urllib.parse.unquote_plus if plus_as_space else urllib.parse.unquote
        for _ in range(5):
            decoded = decoder(current)
            if decoded == current:
                break
            current = decoded
        return current

    @classmethod
    def _url_decode_variants(cls, raw_text: str) -> list[str]:
        base = raw_text or ""
        raw_plus = cls._url_decode_bounded(base, plus_as_space=False)
        if "+" not in base and "+" not in raw_plus:
            return [raw_plus]
        form_plus = cls._url_decode_bounded(base, plus_as_space=True)
        if form_plus == raw_plus:
            return [raw_plus]
        return [raw_plus, form_plus]

    @classmethod
    def extract_structured_and_text_with_meta(
        cls,
        raw_text: str,
        *,
        plus_as_space: bool = False,
    ) -> tuple[str, list[tuple[str, str]], bool, bool]:
        """Giải mã URL, kiểm tra độ sâu JSON trước khi parse, làm phẳng không đệ quy và chuẩn hóa Unicode/HTML."""
        url_decoded = cls._url_decode_bounded(raw_text or "", plus_as_space=plus_as_space)
        if "\x00" in url_decoded:
            url_decoded = url_decoded.replace("\x00", "")
        kv_pairs: list[tuple[str, str]] = []
        working_text = url_decoded
        deeply_nested = False
        json_nodes_exceeded = False

        stripped = url_decoded.strip()
        if stripped.startswith("{") or stripped.startswith("["):
            if _check_json_nesting_depth(stripped, MAX_JSON_NESTING_DEPTH):
                deeply_nested = True
                working_text = _decode_unicode_and_hex_escapes(url_decoded[:MAX_JSON_TOTAL_TEXT])
            else:
                try:
                    parsed = json.loads(stripped)
                    kv_pairs, truncated = _flatten_json_values(parsed)
                    if kv_pairs:
                        working_text = " ".join(f"{k}={v}" if k else v for k, v in kv_pairs)
                    if truncated:
                        # Khi vượt ngưỡng nút hoặc tổng ký tự JSON, vẫn quét phần đuôi (giới hạn an toàn)
                        # để chặn tấn công độn padding ở đầu mảng/object và giấu payload ở cuối.
                        tail_limit = MAX_JSON_TOTAL_TEXT // 2
                        tail_raw = url_decoded[-tail_limit:]
                        tail_decoded = _decode_unicode_and_hex_escapes(tail_raw).replace("\\/", "/")
                        working_text = f"{working_text} {tail_decoded}" if working_text else tail_decoded
                        if len(kv_pairs) >= MAX_JSON_NODES - 1 or len(stripped) <= MAX_JSON_TOTAL_TEXT:
                            json_nodes_exceeded = True
                except (ValueError, TypeError, RecursionError, MemoryError) as exc:
                    if isinstance(exc, (RecursionError, MemoryError)):
                        deeply_nested = True
                    working_text = _decode_unicode_and_hex_escapes(url_decoded[:MAX_JSON_TOTAL_TEXT])
        else:
            working_text = _decode_unicode_and_hex_escapes(url_decoded)

        if not working_text.isascii():
            working_text = unicodedata.normalize("NFKC", working_text)
        if "\x00" in working_text:
            working_text = working_text.replace("\x00", "")
        if "&" in working_text:
            working_text = _unescape_html_bounded(working_text, max_layers=3)
        if "${" in working_text:
            working_text = _collapse_log4j_lookups(working_text)
        if "j" in working_text.lower() and ":" in working_text:
            working_text = _JS_CONTROL_WS_RE.sub("javascript:", working_text)
        return working_text, kv_pairs, deeply_nested, json_nodes_exceeded

    @classmethod
    def extract_structured_and_text(cls, raw_text: str) -> tuple[str, list[tuple[str, str]]]:
        working_text, kv_pairs, _, _ = cls.extract_structured_and_text_with_meta(raw_text, plus_as_space=True)
        return working_text, kv_pairs

    @classmethod
    def normalize_payload(cls, raw_text: str) -> str:
        normalized, _, _, _ = cls.extract_structured_and_text_with_meta(raw_text)
        return normalized

    @staticmethod
    def strip_inline_sql_comments(text: str) -> str:
        unwrapped = _MYSQL_VERSION_COMMENT_RE.sub(r" \1 ", text)
        return _INLINE_COMMENT_RE.sub("", unwrapped)

    @staticmethod
    def space_inline_sql_comments(text: str) -> str:
        unwrapped = _MYSQL_VERSION_COMMENT_RE.sub(r" \1 ", text)
        return _INLINE_COMMENT_RE.sub(" ", unwrapped)

    @staticmethod
    def _evaluate_scored_patterns(
        targets: tuple[str, ...],
        patterns: list[tuple[str, re.Pattern[str], int]],
        threshold: int,
    ) -> tuple[bool, str, int]:
        total_score = 0
        matched_labels: list[str] = []
        for label, regex, weight in patterns:
            if any(regex.search(t) for t in targets):
                total_score += weight
                matched_labels.append(label)
                if total_score >= threshold:
                    return True, matched_labels[0], total_score
        return False, "", total_score

    @staticmethod
    def _evaluate_ssrf(
        normalized_text: str,
        kv_pairs: list[tuple[str, str]],
        endpoint: str,
        threshold: int,
    ) -> tuple[bool, str, int]:
        lower_all = normalized_text.lower()
        if "://" not in lower_all:
            return False, "", 0
        matched, label, score = DetectionEngine._evaluate_scored_patterns(
            (normalized_text,), SSRF_STRONG_PATTERNS, threshold
        )
        if matched:
            return True, label, score

        # Kiểm tra TẤT CẢ URL http(s):// (bao gồm userinfo evil@127.0.0.1, DNS rebinding nip.io/sslip.io/localtest.me, IP obfuscated)
        for match in _ANY_SCHEME_URL_RE.finditer(normalized_text):
            scheme = match.group(1).lower()
            userinfo = match.group(2)
            host = (match.group(3) or "").strip("[]").lower().rstrip(".")
            if not host:
                continue
            if scheme in DANGEROUS_SSRF_SCHEMES and (
                userinfo is not None
                or host in ("localhost", "metadata.google.internal")
                or _is_rebinding_internal_host(host)
                or scheme == "file"
            ):
                return True, f"Dangerous SSRF scheme '{scheme}:'", max(6, threshold)
            if scheme in ("http", "https"):
                ip_obj, was_obfuscated = _parse_obfuscated_ip(host)
                if _is_rebinding_internal_host(host):
                    return True, f"DNS Rebinding Internal SSRF ({host})", max(6, threshold)
                if host == "metadata.google.internal" or (userinfo is not None and host == "localhost"):
                    return True, f"Internal Host SSRF ({host})", max(6, threshold)
                if ip_obj is not None and _is_internal_ip_obj(ip_obj):
                    if was_obfuscated or userinfo is not None:
                        return True, f"Obfuscated Internal IP SSRF ({host})", max(6, threshold)

        # Kiểm tra URL nội bộ hoặc scheme nguy hiểm trong mọi giá trị JSON/form (không chỉ tên trường SSRF_URL_PARAM_NAMES),
        # nhưng miễn trừ URL nằm lẫn trong câu văn xuôi tự do ở các trường không phải URL param.
        for key, val in kv_pairs:
            if "://" not in val:
                continue
            stripped_val = val.strip()
            is_url_param = key.lower() in SSRF_URL_PARAM_NAMES
            for match in _ANY_SCHEME_URL_RE.finditer(stripped_val):
                scheme = match.group(1).lower()
                host = (match.group(3) or "").strip("[]").lower().rstrip(".")
                rest_path = match.group(4) or ""
                is_standalone_url = match.start() == 0 and match.end() == len(stripped_val)
                if scheme in DANGEROUS_SSRF_SCHEMES:
                    if scheme == "file" and not host and not rest_path.strip("/"):
                        continue
                    return True, f"Dangerous SSRF scheme '{scheme}:' in field '{key}'", max(6, threshold)
                if not is_url_param and not is_standalone_url:
                    continue
                ip_obj, _ = _parse_obfuscated_ip(host)
                if (
                    host == "metadata.google.internal"
                    or _is_rebinding_internal_host(host)
                    or (ip_obj is not None and _is_internal_ip_obj(ip_obj))
                    or (is_url_param and host == "localhost")
                ):
                    return True, f"Internal SSRF in field '{key}'", max(5, threshold)

        # Kiểm tra key=url trong query string / form text (bất kỳ tên trường nào khi giá trị là URL độc lập)
        for candidate in (endpoint, normalized_text):
            for m in _KV_URL_CONTEXT_RE.finditer(candidate):
                param_name, url_val = m.group(1).lower(), m.group(2)
                is_url_param = param_name in SSRF_URL_PARAM_NAMES
                end_pos = m.end()
                is_standalone_kv = end_pos == len(candidate) or candidate[end_pos] in "&\"',}"
                if not is_url_param and not is_standalone_kv:
                    continue
                url_match = _ANY_SCHEME_URL_RE.search(url_val)
                if not url_match:
                    continue
                scheme = url_match.group(1).lower()
                host = (url_match.group(3) or "").strip("[]").lower().rstrip(".")
                if scheme in DANGEROUS_SSRF_SCHEMES:
                    if scheme == "file" and not host and not (url_match.group(4) or "").strip("/"):
                        continue
                    return True, f"Dangerous SSRF scheme '{scheme}:' in param '{param_name}'", max(6, threshold)
                ip_obj, _ = _parse_obfuscated_ip(host)
                if (
                    (is_url_param and host == "localhost")
                    or host == "metadata.google.internal"
                    or _is_rebinding_internal_host(host)
                    or (ip_obj is not None and _is_internal_ip_obj(ip_obj))
                ):
                    return True, f"Internal SSRF in param '{param_name}'", max(5, threshold)

        return False, "", 0

    async def sliding_window_hit(self, key: str, window_seconds: int) -> int:
        now = time.time()
        member = f"{now}:{uuid.uuid4().hex[:8]}"
        pipe = self.redis.pipeline()
        pipe.zremrangebyscore(key, 0, now - window_seconds)
        pipe.zadd(key, {member: now})
        pipe.zcard(key)
        pipe.expire(key, window_seconds + 5)
        _, _, count, _ = await pipe.execute()
        return int(count)

    async def _load_rules(self, db: AsyncSession) -> dict[str, DetectionRuleModel]:
        global _rules_cache_data, _rules_cache_expires_at
        now = time.monotonic()
        if _rules_cache_data is not None and now < _rules_cache_expires_at:
            return _rules_cache_data
        rows = (await db.execute(select(DetectionRuleModel))).scalars().all()
        loaded = {r.id: r for r in rows}
        _rules_cache_data = loaded
        _rules_cache_expires_at = now + RULES_CACHE_TTL_SECONDS
        return loaded

    async def update_event_block_status(
        self,
        db: AsyncSession,
        event_code: str,
        blocked: bool,
        auto_blocked: bool | None = None,
    ) -> None:
        row = (
            await db.execute(select(AttackEventModel).where(AttackEventModel.event_code == event_code))
        ).scalar_one_or_none()
        if not row:
            return
        row.auto_blocked = bool(blocked if auto_blocked is None else auto_blocked)
        row.status = "Blocked" if blocked else "Logged"
        await db.commit()

    def _is_ddos_excluded_path(self, endpoint: str) -> bool:
        clean = (endpoint or "/").split("?", 1)[0]
        normalized = posixpath.normpath(clean)
        if normalized != "/" and normalized.endswith("/"):
            normalized = normalized.rstrip("/")
        excluded = set(settings.ddos_excluded_paths or [])
        excluded.add("/api/v1/health")
        return normalized in excluded

    async def _persist_finding(
        self,
        db: AsyncSession,
        event: HttpLogInput,
        matched_rule: Any,
        matched_pattern: str,
        is_whitelisted: bool,
        score: int = 0,
        detection_source: str = "rule",
        ml_score: float | None = None,
    ) -> DetectionResult:
        now_iso = datetime.now(timezone.utc).isoformat()
        event_code = f"EVT-{uuid.uuid4().hex[:6].upper()}"
        rule_mode = getattr(matched_rule, "mode", "enforce") or "enforce"
        should_auto_block = (
            bool(matched_rule.auto_block)
            and not is_whitelisted
            and rule_mode != "detect_only"
        )
        should_block_request = (
            bool(getattr(matched_rule, "block_request", True))
            and not is_whitelisted
            and rule_mode != "detect_only"
        )

        safe_endpoint = redact_sensitive_text(event.endpoint[:2000])
        safe_payload = redact_sensitive_text(event.payload[:4000])
        rounded_ml_score = round(float(ml_score), 4) if ml_score is not None else None

        record = AttackEventModel(
            event_code=event_code,
            source_ip=event.source_ip,
            origin=event.origin,
            method=event.method.upper(),
            endpoint=safe_endpoint,
            attack_type=matched_rule.attack_type,
            severity=matched_rule.severity,
            rule_id=matched_rule.id,
            rule_name=matched_rule.name,
            payload=safe_payload,
            matched_pattern=matched_pattern[:255],
            status="Logged",
            auto_blocked=False,
            detection_source=detection_source,
            ml_score=rounded_ml_score,
        )
        db.add(record)
        await db.commit()

        return DetectionResult(
            event_code=event_code,
            occurred_at=now_iso,
            source_ip=event.source_ip,
            origin=event.origin,
            method=event.method.upper(),
            endpoint=safe_endpoint,
            attack_type=matched_rule.attack_type,
            severity=matched_rule.severity,
            rule_id=matched_rule.id,
            rule_name=matched_rule.name,
            payload=safe_payload,
            matched_pattern=matched_pattern[:255],
            status="Logged",
            auto_blocked=False,
            ttl_minutes=matched_rule.block_ttl_minutes,
            should_auto_block=should_auto_block,
            should_block_request=should_block_request,
            rule_mode=rule_mode,
            score=score,
            detection_source=detection_source,
            ml_score=rounded_ml_score,
        )

    def _build_scan_materials(self, event: HttpLogInput) -> tuple[str, list[tuple[str, str]], str, bool, bool]:
        endpoint_norm, ep_kv, ep_deep, ep_nodes_exceeded = self.extract_structured_and_text_with_meta(
            event.endpoint or "", plus_as_space=False
        )
        payload_norm, pl_kv, pl_deep, pl_nodes_exceeded = self.extract_structured_and_text_with_meta(
            event.payload or "", plus_as_space=False
        )

        # Dual variant for form-encoded '+' in query strings / payloads (keeps raw '+' intact in primary pass)
        extra_parts: list[str] = []
        if "+" in (event.endpoint or ""):
            ep_plus, ep_plus_kv, ep_plus_deep, ep_plus_nodes = self.extract_structured_and_text_with_meta(
                event.endpoint or "", plus_as_space=True
            )
            if ep_plus != endpoint_norm:
                extra_parts.append(ep_plus)
                ep_kv.extend(ep_plus_kv)
            ep_deep = ep_deep or ep_plus_deep
            ep_nodes_exceeded = ep_nodes_exceeded or ep_plus_nodes
        if "+" in (event.payload or "") and not (event.payload or "").lstrip().startswith(("{", "[")):
            pl_plus, pl_plus_kv, pl_plus_deep, pl_plus_nodes = self.extract_structured_and_text_with_meta(
                event.payload or "", plus_as_space=True
            )
            if pl_plus != payload_norm:
                extra_parts.append(pl_plus)
                pl_kv.extend(pl_plus_kv)
            pl_deep = pl_deep or pl_plus_deep
            pl_nodes_exceeded = pl_nodes_exceeded or pl_plus_nodes

        header_parts: list[str] = []
        if event.headers:
            lower_headers = {k.lower(): v for k, v in event.headers.items()}
            for h_name in SECURITY_INSPECTED_HEADERS:
                val = lower_headers.get(h_name)
                if val:
                    h_norm = self.normalize_payload(val)
                    header_parts.append(h_norm)
                    if h_name == "x-forwarded-host":
                        ep_kv.append(("redirect", f"http://{h_norm}/"))

        combined_parts = [p for p in (endpoint_norm, payload_norm, *extra_parts, *header_parts) if p]
        combined_text = " ".join(combined_parts)
        return (
            combined_text,
            ep_kv + pl_kv,
            endpoint_norm,
            bool(ep_deep or pl_deep),
            bool(ep_nodes_exceeded or pl_nodes_exceeded),
        )

    def _match_signatures_sync(
        self,
        rules: dict[str, DetectionRuleModel],
        event: HttpLogInput,
    ) -> tuple[DetectionRuleModel | None, str, int]:
        normalized, kv_pairs, endpoint_norm, deeply_nested, json_nodes_exceeded = self._build_scan_materials(event)
        if deeply_nested and settings.block_deeply_nested_json:
            fallback_rule = (
                rules.get("RULE-MALFORMED-01")
                or rules.get("RULE-DDOS-01")
                or rules.get("RULE-SQLI-01")
                or next((r for r in rules.values() if r.enabled), None)
            )
            if fallback_rule and fallback_rule.enabled:
                return fallback_rule, f"Deeply Nested JSON (> {MAX_JSON_NESTING_DEPTH} levels)", 6

        lower_norm = normalized.lower()
        has_inline_comment = "/*" in normalized
        if has_inline_comment:
            comment_collapsed = self.strip_inline_sql_comments(normalized)
            comment_spaced = self.space_inline_sql_comments(normalized)
            sqli_targets: tuple[str, ...] = (normalized, comment_collapsed, comment_spaced)
            xss_targets: tuple[str, ...] = (normalized, comment_collapsed)
            collapsed_lower = comment_collapsed.lower()
            sqli_check_lower = f"{lower_norm}\n{collapsed_lower}\n{comment_spaced.lower()}"
            xss_check_lower = f"{lower_norm}\n{collapsed_lower}"
        else:
            sqli_targets = (normalized,)
            xss_targets = (normalized,)
            sqli_check_lower = lower_norm
            xss_check_lower = lower_norm

        def _pattern_relevant(label: str) -> bool:
            if label in ("UNION SELECT", "Weak UNION SELECT"):
                return "union" in sqli_check_lower and "select" in sqli_check_lower
            if label == "SQL ORDER BY Comment Probe":
                return "order" in sqli_check_lower and "by" in sqli_check_lower and ("--" in sqli_check_lower or "#" in sqli_check_lower)
            if label == "Boolean / Arithmetic Tautology":
                return ("=" in sqli_check_lower or ">" in sqli_check_lower) and ("or" in sqli_check_lower or "and" in sqli_check_lower)
            if label == "Error-Based / Metadata SQLi":
                return any(
                    k in sqli_check_lower
                    for k in (
                        "extractvalue",
                        "updatexml",
                        "load_file",
                        "benchmark",
                        "information_schema",
                        "xp_cmdshell",
                        "sp_executesql",
                        "utl_http",
                        "execute",
                        "declare",
                    )
                )
            if label == "Stacked Query":
                return ";" in normalized
            if label == "SQL Quote + Comment Termination":
                return ("'" in sqli_check_lower or '"' in sqli_check_lower) and ("--" in sqli_check_lower or "#" in sqli_check_lower)
            if label == "Time-Based Blind SQLi":
                return "sleep" in sqli_check_lower or "waitfor" in sqli_check_lower
            if label == "SQL Subquery Injection":
                return "select" in sqli_check_lower and "from" in sqli_check_lower and "(" in sqli_check_lower
            if label == "Contextual SQL Comment (--)":
                return "--" in sqli_check_lower
            if label == "Hex Literal in SQL Context":
                return "0x" in sqli_check_lower
            if label == "Weak Inline SQL Comment":
                return has_inline_comment
            if label in ("<script> tag", "HTML Tag Event Handler", "iframe srcdoc XSS", "Dangerous Scriptable Tag Attribute"):
                return "<" in xss_check_lower
            if label == "<style> CSS XSS":
                return "style" in xss_check_lower
            if label == "UTF-7 Script XSS":
                return "+adw-" in xss_check_lower
            if label == "Inline Event Handler":
                return "=" in xss_check_lower and "on" in xss_check_lower
            if label == "data:text/html URI":
                return ":" in xss_check_lower and "data" in xss_check_lower
            if label in ("javascript: URI in Attribute/Call", "Weak javascript: Scheme"):
                return any(s in xss_check_lower for s in ("javascript", "vbscript", "livescript", "mocha"))
            if label == "JNDI / Log4Shell Injection":
                return "${" in normalized
            if label == "Shell IFS / Brace Obfuscation":
                return "${ifs}" in lower_norm or "{" in normalized
            if label == "Dangerous Backtick Command":
                return "`" in normalized
            if label == "Shell Command Substitution / Pipe / Newline":
                return any(tok in normalized for tok in (";", "|", "&", "$(", "\n", "\r"))
            if label == "Weak Inline Backtick Command":
                return "`" in normalized
            if label == "System File Read Command":
                return "/etc/" in lower_norm or "/proc/" in lower_norm
            if label == "Contextual Semicolon Command":
                return ";" in normalized
            if label in ("Multi-Segment Traversal (../../)", "Single Directory Traversal (../)"):
                return ".." in normalized
            if label == "Sensitive Host File Probe":
                return any(
                    k in lower_norm
                    for k in (
                        "etc/",
                        "etc\\",
                        "proc/",
                        "win.ini",
                        "windows",
                        ".ssh",
                        ".git/",
                        "web.config",
                        "boot.ini",
                        "grub.conf",
                        "global.asa",
                        ".bashrc",
                        ".bash_history",
                        ".bash_profile",
                    )
                )
            return True

        matched_rule: DetectionRuleModel | None = None
        matched_pattern = ""
        matched_score = 0

        sqli_rule = rules.get("RULE-SQLI-01")
        if sqli_rule and sqli_rule.enabled:
            threshold = max(1, int(getattr(sqli_rule, "anomaly_threshold", DEFAULT_ANOMALY_THRESHOLD) or DEFAULT_ANOMALY_THRESHOLD))
            total_sqli = 0
            first_label = ""
            for label, regex, weight in SQLI_SCORED_PATTERNS:
                if not _pattern_relevant(label):
                    continue
                targets = (normalized,) if label in ("Stacked Query", "Weak Inline SQL Comment") else sqli_targets
                if any(regex.search(t) for t in targets):
                    total_sqli += weight
                    if not first_label:
                        first_label = label
                    if total_sqli >= threshold:
                        matched_rule = sqli_rule
                        matched_pattern = first_label
                        matched_score = total_sqli
                        break

        if not matched_rule:
            xss_rule = rules.get("RULE-XSS-01")
            if xss_rule and xss_rule.enabled:
                threshold = max(1, int(getattr(xss_rule, "anomaly_threshold", DEFAULT_ANOMALY_THRESHOLD) or DEFAULT_ANOMALY_THRESHOLD))
                relevant_xss = [p for p in XSS_SCORED_PATTERNS if _pattern_relevant(p[0])]
                if relevant_xss:
                    hit, label, score = self._evaluate_scored_patterns(xss_targets, relevant_xss, threshold)
                    if hit:
                        matched_rule = xss_rule
                        matched_pattern = label
                        matched_score = score

        if not matched_rule:
            cmdi_rule = rules.get("RULE-CMDI-01")
            if cmdi_rule and cmdi_rule.enabled:
                threshold = max(1, int(getattr(cmdi_rule, "anomaly_threshold", DEFAULT_ANOMALY_THRESHOLD) or DEFAULT_ANOMALY_THRESHOLD))
                relevant_cmdi = [p for p in CMDI_SCORED_PATTERNS if _pattern_relevant(p[0])]
                cmd_score = 0
                cmd_label = ""
                if relevant_cmdi:
                    hit, label, score = self._evaluate_scored_patterns((normalized,), relevant_cmdi, threshold)
                    cmd_score = score
                    cmd_label = label
                    if hit:
                        matched_rule = cmdi_rule
                        matched_pattern = label
                        matched_score = score
                if not matched_rule:
                    # Kiểm tra các tham số mang tên dạng lệnh (cmd, exec, host, ip, ping, arg...) kể cả khi có khoảng trắng sau ';' hoặc backtick đa từ
                    param_candidates: list[str] = [val for key, val in kv_pairs if key.lower() in COMMAND_PARAM_NAMES]
                    for source_text in (event.endpoint or "", "" if kv_pairs else (event.payload or "")):
                        if "=" in source_text:
                            decoded_src = self._url_decode_bounded(source_text, plus_as_space=True)
                            for m_kv in _COMMAND_PARAM_KV_RE.finditer(decoded_src):
                                param_candidates.append(m_kv.group(1))
                    for candidate in param_candidates:
                        if _CMDI_PARAM_SHELL_RE.search(candidate):
                            matched_rule = cmdi_rule
                            matched_pattern = "Command Param Shell Injection"
                            matched_score = max(6, cmd_score, threshold)
                            break
                        if not matched_rule and cmd_label:
                            matched_score = cmd_score

        if not matched_rule:
            trav_rule = rules.get("RULE-TRAV-01")
            if trav_rule and trav_rule.enabled:
                threshold = max(1, int(getattr(trav_rule, "anomaly_threshold", DEFAULT_ANOMALY_THRESHOLD) or DEFAULT_ANOMALY_THRESHOLD))
                relevant_trav = [p for p in PATH_TRAVERSAL_SCORED_PATTERNS if _pattern_relevant(p[0])]
                if relevant_trav:
                    hit, label, score = self._evaluate_scored_patterns((normalized,), relevant_trav, threshold)
                    if hit:
                        matched_rule = trav_rule
                        matched_pattern = label
                        matched_score = score

        if not matched_rule:
            ssrf_rule = rules.get("RULE-SSRF-01")
            if ssrf_rule and ssrf_rule.enabled:
                threshold = max(1, int(getattr(ssrf_rule, "anomaly_threshold", DEFAULT_ANOMALY_THRESHOLD) or DEFAULT_ANOMALY_THRESHOLD))
                hit, label, score = self._evaluate_ssrf(normalized, kv_pairs, endpoint_norm, threshold)
                if hit:
                    matched_rule = ssrf_rule
                    matched_pattern = label
                    matched_score = score

        if not matched_rule:
            nosqli_rule = rules.get("RULE-NOSQLI-01")
            if nosqli_rule and nosqli_rule.enabled:
                op_key = next((k for k, _ in kv_pairs if k.lower() in _NOSQLI_OPERATORS), "")
                if op_key:
                    matched_rule = nosqli_rule
                    matched_pattern = f"MongoDB operator key ({op_key})"
                    matched_score = 5
                elif "$" in normalized and _NOSQLI_RAW_RE.search(normalized):
                    matched_rule = nosqli_rule
                    matched_pattern = "MongoDB operator injection"
                    matched_score = 5

        if not matched_rule:
            ssti_rule = rules.get("RULE-SSTI-01")
            if ssti_rule and ssti_rule.enabled and any(tok in normalized for tok in ("{{", "{%", "${", "#{", "<%=")):
                threshold = max(1, int(getattr(ssti_rule, "anomaly_threshold", DEFAULT_ANOMALY_THRESHOLD) or DEFAULT_ANOMALY_THRESHOLD))
                hit, label, score = self._evaluate_scored_patterns((normalized,), _SSTI_SCORED_PATTERNS, threshold)
                if hit:
                    matched_rule = ssti_rule
                    matched_pattern = label
                    matched_score = score

        if not matched_rule and json_nodes_exceeded and settings.block_deeply_nested_json:
            malformed_rule = rules.get("RULE-MALFORMED-01")
            if malformed_rule and malformed_rule.enabled:
                return malformed_rule, f"Excessive JSON Nodes (> {MAX_JSON_NODES} nodes)", 6

        return matched_rule, matched_pattern, matched_score

    def _score_ml(self, event: HttpLogInput) -> float | None:
        if not settings.ml_enabled:
            return None
        clf = self._ml_classifier if self._ml_classifier is not None else get_ml_classifier()
        if clf is None or not clf.enabled:
            return None
        combined = f"{event.endpoint or ''} {event.payload or ''}".strip()
        return clf.predict_proba(combined)

    def _resolve_ml_thresholds(self) -> tuple[float, float]:
        clf = self._ml_classifier if self._ml_classifier is not None else get_ml_classifier()
        raw_block = getattr(clf, "block_threshold", None) if clf is not None else None
        raw_review = getattr(clf, "review_threshold", None) if clf is not None else None
        block_thr = (
            float(raw_block)
            if isinstance(raw_block, (int, float)) and not isinstance(raw_block, bool)
            else settings.ml_block_threshold
        )
        review_thr = (
            float(raw_review)
            if isinstance(raw_review, (int, float)) and not isinstance(raw_review, bool)
            else settings.ml_review_threshold
        )
        return block_thr, min(review_thr, block_thr)

    @staticmethod
    def _build_ml_rule() -> SimpleNamespace:
        is_enforce = settings.ml_mode == "enforce"
        return SimpleNamespace(
            id="ML-CLASSIFIER-01",
            name="Phát hiện bất thường payload bằng lớp ML",
            attack_type="ML-Anomaly",
            severity="Medium" if not is_enforce else "High",
            enabled=True,
            auto_block=False,
            block_request=is_enforce,
            block_ttl_minutes=30,
            mode=settings.ml_mode,
            anomaly_threshold=0,
        )

    async def inspect_signatures(
        self,
        db: AsyncSession,
        event: HttpLogInput,
        is_whitelisted: bool = False,
    ) -> DetectionResult | None:
        rules = await self._load_rules(db)
        total_len = len(event.payload or "") + len(event.endpoint or "")
        if total_len > 16384:
            matched_rule, matched_pattern, matched_score = await asyncio.to_thread(
                self._match_signatures_sync, rules, event
            )
        else:
            matched_rule, matched_pattern, matched_score = self._match_signatures_sync(rules, event)

        ml_score = self._score_ml(event) if settings.ml_enabled else None

        if matched_rule:
            return await self._persist_finding(
                db,
                event,
                matched_rule,
                matched_pattern,
                is_whitelisted,
                score=matched_score,
                detection_source="rule",
                ml_score=ml_score,
            )

        if ml_score is not None:
            block_thr, review_thr = self._resolve_ml_thresholds()
            if ml_score >= block_thr:
                return await self._persist_finding(
                    db,
                    event,
                    self._build_ml_rule(),
                    f"ml_score={ml_score:.4f} >= {block_thr:.2f}",
                    is_whitelisted,
                    score=int(round(ml_score * 10)),
                    detection_source="ml",
                    ml_score=ml_score,
                )
            if ml_score >= review_thr:
                safe_ep = redact_sensitive_text((event.endpoint or "")[:200])
                logger.info(
                    "ML review candidate: ip=%s method=%s endpoint=%s score=%.4f (review_threshold=%.2f)",
                    event.source_ip,
                    event.method,
                    safe_ep,
                    ml_score,
                    review_thr,
                )

        return None

    async def inspect_rate_rules(
        self,
        db: AsyncSession,
        event: HttpLogInput,
        is_whitelisted: bool = False,
    ) -> DetectionResult | None:
        rules = await self._load_rules(db)
        matched_rule: DetectionRuleModel | None = None
        matched_pattern = ""

        bf_rule = rules.get("RULE-BF-01")
        if (
            bf_rule
            and bf_rule.enabled
            and "/auth/login" in event.endpoint.lower()
            and event.status_code in (401, 429)
        ):
            hits = await self.sliding_window_hit(
                f"sentinel:win:bf:{event.source_ip}", bf_rule.window_seconds
            )
            if hits >= bf_rule.threshold_value:
                matched_rule = bf_rule
                matched_pattern = f"failed_logins={hits} >= {bf_rule.threshold_value}/{bf_rule.window_seconds}s"

        if not matched_rule and not self._is_ddos_excluded_path(event.endpoint):
            ddos_rule = rules.get("RULE-DDOS-01")
            if ddos_rule and ddos_rule.enabled:
                rps = await self.sliding_window_hit(
                    f"sentinel:win:ddos:{event.source_ip}", ddos_rule.window_seconds
                )
                if rps > ddos_rule.threshold_value:
                    matched_rule = ddos_rule
                    matched_pattern = f"rps={rps} > {ddos_rule.threshold_value}/{ddos_rule.window_seconds}s"

        if not matched_rule:
            return None

        return await self._persist_finding(db, event, matched_rule, matched_pattern, is_whitelisted)

    async def inspect_request(
        self,
        db: AsyncSession,
        event: HttpLogInput,
        is_whitelisted: bool = False,
    ) -> DetectionResult | None:
        sig_finding = await self.inspect_signatures(db, event, is_whitelisted=is_whitelisted)
        if sig_finding is not None:
            return sig_finding
        return await self.inspect_rate_rules(db, event, is_whitelisted=is_whitelisted)
