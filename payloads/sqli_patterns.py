"""
payloads/sqli_patterns.py
Valhalla Security Labs

SQL error signature library + matcher for stage 8.

Patterns are grouped by DBMS for provenance. The matcher returns the FIRST
DBMS whose pattern matches; if multiple could match, returns "generic".
"""

from __future__ import annotations

import re
from typing import Optional


SQL_ERROR_PATTERNS: dict[str, list[re.Pattern]] = {
    "mysql": [
        re.compile(r"you have an error in your sql syntax", re.IGNORECASE),
        re.compile(r"warning:\s*mysql", re.IGNORECASE),
        re.compile(r"mysql_fetch_(array|assoc|row)", re.IGNORECASE),
        re.compile(r"mysqli?_", re.IGNORECASE),
        re.compile(r"check the manual that corresponds to your (mysql|mariadb) server version", re.IGNORECASE),
        re.compile(r"sql syntax.*mysql", re.IGNORECASE),
        re.compile(r"mariadb.*error", re.IGNORECASE),
        re.compile(r"unknown column '[^']*' in", re.IGNORECASE),
    ],
    "postgresql": [
        re.compile(r"postgresql.*error", re.IGNORECASE),
        re.compile(r"pg_query\(\)", re.IGNORECASE),
        re.compile(r"pg_exec\(\)", re.IGNORECASE),
        re.compile(r"unterminated quoted string at or near", re.IGNORECASE),
        re.compile(r"syntax error at or near", re.IGNORECASE),
        re.compile(r"invalid input syntax for type", re.IGNORECASE),
        re.compile(r'relation ".*" does not exist', re.IGNORECASE),
    ],
    "mssql": [
        re.compile(r"microsoft (ole db|sql server|odbc)", re.IGNORECASE),
        re.compile(r"sqlserver jdbc driver", re.IGNORECASE),
        re.compile(r"incorrect syntax near", re.IGNORECASE),
        re.compile(r"system\.data\.sqlclient", re.IGNORECASE),
        re.compile(r"unclosed quotation mark after the character string", re.IGNORECASE),
        re.compile(r"arithmetic overflow error converting", re.IGNORECASE),
    ],
    "oracle": [
        re.compile(r"oracle.*error", re.IGNORECASE),
        re.compile(r"ora-\d{4,5}", re.IGNORECASE),
        re.compile(r"quoted string not properly terminated", re.IGNORECASE),
        re.compile(r"warning:\s*oci_", re.IGNORECASE),
        re.compile(r"oracle\.jdbc", re.IGNORECASE),
    ],
    "sqlite": [
        re.compile(r"sqlite.*error", re.IGNORECASE),
        re.compile(r"sqlite3\.operationalerror", re.IGNORECASE),
        re.compile(r"unrecognized token:", re.IGNORECASE),
        re.compile(r"no such table:", re.IGNORECASE),
        re.compile(r"sqlite_fetch_array", re.IGNORECASE),
    ],
    "generic": [
        re.compile(r"sql\s+syntax\s+error", re.IGNORECASE),
        re.compile(r"sql\s+error", re.IGNORECASE),
        re.compile(r"database\s+error", re.IGNORECASE),
        re.compile(r"syntax\s+error\s+in\s+your\s+sql", re.IGNORECASE),
        re.compile(r"odbc\s+sql", re.IGNORECASE),
        re.compile(r"jdbc\s+exception", re.IGNORECASE),
        re.compile(r"syntax error.*sql", re.IGNORECASE),
        re.compile(r"unexpected end of sql command", re.IGNORECASE),
        re.compile(r"invalid query", re.IGNORECASE),
    ],
}

STACK_TRACE_PATTERNS: list[re.Pattern] = [
    re.compile(r"at\s+[\w.$]+\([\w.]+\.java:\d+\)"),
    re.compile(r"fatal error:.*on line \d+", re.IGNORECASE),
    re.compile(r"traceback \(most recent call last\)", re.IGNORECASE),
    re.compile(r"system\.data\.sqlclient\.sqlexception", re.IGNORECASE),
    re.compile(r"system\.exception", re.IGNORECASE),
    re.compile(r"stack trace:", re.IGNORECASE),
]


def match_sql_error(text: str) -> Optional[str]:
    """Return the DBMS key whose pattern matched, or None."""
    if not text:
        return None
    for dbms, patterns in SQL_ERROR_PATTERNS.items():
        for pat in patterns:
            if pat.search(text):
                return dbms
    return None


def match_stack_trace(text: str) -> Optional[str]:
    """Return a short label if a stack trace pattern matched, or None."""
    if not text:
        return None
    for pat in STACK_TRACE_PATTERNS:
        m = pat.search(text)
        if m:
            return m.group(0)[:60]
    return None
