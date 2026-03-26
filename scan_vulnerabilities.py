#!/usr/bin/env python3
"""
Vulnerability scanner for the vulnerable_archive Django application.

Scans for the exact patterns documented in SECURITY_AUDIT.md, grouped by
OWASP Top 10:2025 category. Intended for use in CI/CD pipelines.

Usage:
    python scan_vulnerabilities.py

Exit codes:
    0 — no vulnerabilities found
    1 — one or more vulnerabilities found
"""

import re
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, List, Optional

# ---------------------------------------------------------------------------
# Repo root — resolve relative to this script's location
# ---------------------------------------------------------------------------
REPO_ROOT = Path(__file__).resolve().parent


# ---------------------------------------------------------------------------
# Data structures
# ---------------------------------------------------------------------------

@dataclass
class Finding:
    check_id: str
    owasp_category: str
    severity: str
    file: Path
    line_number: int
    matched_text: str
    description: str


@dataclass
class Check:
    check_id: str
    owasp_category: str
    severity: str
    description: str
    # Glob pattern relative to REPO_ROOT (e.g. "**/*.py")
    file_glob: str
    # Called with (path, lines) → list of (line_number, matched_text)
    # line_number is 1-based; matched_text is the trimmed matching line/snippet
    detector: Callable[[Path, List[str]], List[tuple]]


# ---------------------------------------------------------------------------
# Colour helpers (degrades gracefully when not a TTY)
# ---------------------------------------------------------------------------

def _supports_colour() -> bool:
    return sys.stdout.isatty()


class C:
    if _supports_colour():
        RED    = "\033[91m"
        YELLOW = "\033[93m"
        CYAN   = "\033[96m"
        GREEN  = "\033[92m"
        BOLD   = "\033[1m"
        DIM    = "\033[2m"
        RESET  = "\033[0m"
    else:
        RED = YELLOW = CYAN = GREEN = BOLD = DIM = RESET = ""


def severity_colour(sev: str) -> str:
    return {
        "Critical": C.RED,
        "High":     C.YELLOW,
        "Medium":   C.CYAN,
        "Low":      C.DIM,
    }.get(sev, "")


# ---------------------------------------------------------------------------
# Comment-line detection
# ---------------------------------------------------------------------------

def _is_comment_line(line: str) -> bool:
    """
    Returns True if the line is a comment and should be skipped by pattern checks.
    Handles Python/YAML/TOML/Dockerfile (#), Django templates ({#).
    """
    stripped = line.lstrip()
    return stripped.startswith('#') or stripped.startswith('{#')


# ---------------------------------------------------------------------------
# Generic detector factories
# ---------------------------------------------------------------------------

def regex_detector(pattern: str, flags: int = 0,
                   skip_comments: bool = False) -> Callable:
    """Return all lines matching `pattern`.
    If skip_comments=True, lines that are pure comments are excluded.
    """
    compiled = re.compile(pattern, flags)

    def detect(path: Path, lines: List[str]) -> List[tuple]:
        hits = []
        for i, line in enumerate(lines, start=1):
            if skip_comments and _is_comment_line(line):
                continue
            if compiled.search(line):
                hits.append((i, line.rstrip()))
        return hits

    return detect


def regex_detector_exclude(pattern: str, exclude_pattern: str, flags: int = 0,
                            skip_comments: bool = False) -> Callable:
    """Return lines matching `pattern` but NOT also matching `exclude_pattern`."""
    compiled = re.compile(pattern, flags)
    excl     = re.compile(exclude_pattern, flags)

    def detect(path: Path, lines: List[str]) -> List[tuple]:
        hits = []
        for i, line in enumerate(lines, start=1):
            if skip_comments and _is_comment_line(line):
                continue
            if compiled.search(line) and not excl.search(line):
                hits.append((i, line.rstrip()))
        return hits

    return detect


def absence_detector(must_contain_pattern: str, report_line: int = 1,
                     report_text: str = "(pattern absent in file)") -> Callable:
    """
    File-level check: fires if the file does NOT contain `must_contain_pattern`.
    Reports at `report_line` (default 1) so the output is actionable.
    """
    compiled = re.compile(must_contain_pattern)

    def detect(path: Path, lines: List[str]) -> List[tuple]:
        for line in lines:
            if compiled.search(line):
                return []  # pattern found — no finding
        return [(report_line, report_text)]

    return detect


def multiline_context_detector(anchor_pattern: str, window: int,
                                required_pattern: str, invert: bool = True,
                                flags: int = 0,
                                skip_comments: bool = False) -> Callable:
    """
    For each line matching `anchor_pattern`, examine the surrounding `window`
    lines (anchor ± window).  If `required_pattern` is absent in that window
    (when invert=True), emit a finding on the anchor line.

    With invert=False, fires when required_pattern IS found in the window.
    """
    anchor   = re.compile(anchor_pattern, flags)
    required = re.compile(required_pattern, flags)

    def detect(path: Path, lines: List[str]) -> List[tuple]:
        hits = []
        for i, line in enumerate(lines, start=1):
            if skip_comments and _is_comment_line(line):
                continue
            if anchor.search(line):
                start = max(0, i - 1 - window)
                end   = min(len(lines), i - 1 + window + 1)
                context = "".join(lines[start:end])
                found = bool(required.search(context))
                if invert and not found:
                    hits.append((i, line.rstrip()))
                elif not invert and found:
                    hits.append((i, line.rstrip()))
        return hits

    return detect


def file_context_detector(anchor_pattern: str, required_file_pattern: str,
                           invert: bool = True, flags: int = 0,
                           skip_comments: bool = False) -> Callable:
    """
    For each line matching `anchor_pattern`, search the *entire file* for
    `required_file_pattern`.  Fires when the required pattern is absent from
    the file (invert=True) — i.e. the anchor code is present but its guard
    is missing from the file.
    """
    anchor   = re.compile(anchor_pattern, flags)
    required = re.compile(required_file_pattern, flags)

    def detect(path: Path, lines: List[str]) -> List[tuple]:
        full_text = "".join(lines)
        file_has_required = bool(required.search(full_text))

        hits = []
        for i, line in enumerate(lines, start=1):
            if skip_comments and _is_comment_line(line):
                continue
            if anchor.search(line):
                if invert and not file_has_required:
                    hits.append((i, line.rstrip()))
                elif not invert and file_has_required:
                    hits.append((i, line.rstrip()))
        return hits

    return detect


# ---------------------------------------------------------------------------
# Define all checks — one entry per documented finding
# ---------------------------------------------------------------------------

CHECKS: List[Check] = [

    # -----------------------------------------------------------------------
    # A01:2025 — Broken Access Control
    # -----------------------------------------------------------------------

    Check(
        check_id="A01-01",
        owasp_category="A01:2025 — Broken Access Control",
        severity="Critical",
        description=(
            "IDOR: get_object_or_404(Archive, pk=…) without user=request.user ownership check. "
            "Any authenticated user can access any other user's archive by guessing integer IDs."
        ),
        file_glob="**/archiver/views.py",
        # Skip comment lines; exclude lines that already have the ownership check
        detector=regex_detector_exclude(
            pattern=r"get_object_or_404\s*\(\s*Archive\s*,\s*pk=",
            exclude_pattern=r"user\s*=",
            skip_comments=True,
        ),
    ),

    Check(
        check_id="A01-02",
        owasp_category="A01:2025 — Broken Access Control",
        severity="Medium",
        description=(
            "Cross-user data leak in search SQL: JOIN with auth_user exposes other users' "
            "usernames. The raw SQL query returns username for every matched row regardless "
            "of ownership (IDOR via search results)."
        ),
        file_glob="**/archiver/views.py",
        detector=regex_detector(
            r'JOIN auth_user.*username.*WHERE.*user_id.*=.*\{request\.user\.id\}.*LIKE.*\{',
            flags=re.DOTALL,
        ),
    ),

    # -----------------------------------------------------------------------
    # A02:2025 — Security Misconfiguration
    # -----------------------------------------------------------------------

    Check(
        check_id="A02-01",
        owasp_category="A02:2025 — Security Misconfiguration",
        severity="High",
        description=(
            "DEBUG = True in settings.py. Enables detailed error pages that expose stack "
            "traces, local variables, SQL queries, and the full settings module to anyone "
            "who triggers an unhandled exception."
        ),
        file_glob="**/settings.py",
        # Skip comment lines; also exclude lines where DEBUG is read from env
        detector=regex_detector_exclude(
            pattern=r"^\s*DEBUG\s*=\s*True",
            exclude_pattern=r"environ|os\.",
            skip_comments=True,
        ),
    ),

    Check(
        check_id="A02-02",
        owasp_category="A02:2025 — Security Misconfiguration",
        severity="High",
        description=(
            "ALLOWED_HOSTS = [] (empty list). In DEBUG mode, Django accepts requests with "
            "any Host header, enabling Host header injection and cache-poisoning attacks."
        ),
        file_glob="**/settings.py",
        # Skip comment lines; exclude lines where ALLOWED_HOSTS is read from env
        detector=regex_detector_exclude(
            pattern=r"^\s*ALLOWED_HOSTS\s*=\s*\[\s*\]",
            exclude_pattern=r"environ|os\.",
            skip_comments=True,
        ),
    ),

    Check(
        check_id="A02-03",
        owasp_category="A02:2025 — Security Misconfiguration",
        severity="High",
        description=(
            "SECRET_KEY contains the 'django-insecure-' prefix and is hardcoded in source. "
            "Used to sign session cookies and CSRF tokens — exposure allows session forgery."
        ),
        file_glob="**/settings.py",
        # Skip comment lines; exclude lines where the key is read from env
        detector=regex_detector_exclude(
            pattern=r'SECRET_KEY.*django-insecure-',
            exclude_pattern=r'environ|os\.',
            skip_comments=True,
        ),
    ),

    Check(
        check_id="A02-04",
        owasp_category="A02:2025 — Security Misconfiguration",
        severity="Medium",
        description=(
            "Django development server (manage.py runserver) used as the container entrypoint. "
            "runserver is single-threaded, has no TLS, and is explicitly unsupported for production."
        ),
        file_glob="Dockerfile",
        # Skip comment lines (fix comments include "was: …runserver…")
        detector=regex_detector(r"manage\.py\s+runserver", skip_comments=True),
    ),

    Check(
        check_id="A02-05",
        owasp_category="A02:2025 — Security Misconfiguration",
        severity="Medium",
        description=(
            "Ollama API port 11434 is bound to 0.0.0.0 on the host. The Ollama API has no "
            "authentication — anyone who can reach the host port can pull models and invoke "
            "the LLM directly."
        ),
        file_glob="docker-compose.yml",
        # Skip comment lines; exclude lines that bind to 127.0.0.1 (the fix)
        detector=regex_detector_exclude(
            pattern=r'"11434:11434"',
            exclude_pattern=r'127\.0\.0\.1',
            skip_comments=True,
        ),
    ),

    # -----------------------------------------------------------------------
    # A03:2025 — Software Supply Chain Failures
    # -----------------------------------------------------------------------

    Check(
        check_id="A03-01",
        owasp_category="A03:2025 — Software Supply Chain Failures",
        severity="High",
        description=(
            "PyYAML pinned to version 5.3, which is vulnerable to CVE-2020-14343 (CVSS 9.8). "
            "Allows arbitrary code execution when yaml.load() is called without an explicit "
            "safe Loader. Fixed in PyYAML >= 5.4."
        ),
        file_glob="pyproject.toml",
        # Skip comment lines; match the actual version pin
        detector=regex_detector(r"pyyaml\s*==\s*5\.3", skip_comments=True),
    ),

    Check(
        check_id="A03-02",
        owasp_category="A03:2025 — Software Supply Chain Failures",
        severity="Low",
        description=(
            "LangChain/Ollama dependencies use open-ended >= constraints with no upper bound. "
            "Any future major release will be automatically installed, including versions that "
            "may introduce breaking changes or security vulnerabilities."
        ),
        file_glob="pyproject.toml",
        # Match '>=' version specs; exclude lines that already have an upper bound ',<'
        detector=regex_detector_exclude(
            pattern=r'"(langchain|langchain-community|ollama)>=[0-9]',
            exclude_pattern=r',\s*<',
            skip_comments=True,
        ),
    ),

    # -----------------------------------------------------------------------
    # A04:2025 — Cryptographic Failures
    # -----------------------------------------------------------------------

    Check(
        check_id="A04-01",
        owasp_category="A04:2025 — Cryptographic Failures",
        severity="High",
        description=(
            "JWT signing secret hardcoded as 'do_not_share_this'. The response even "
            "announces the secret is hardcoded. Allows token forgery for any user ID."
        ),
        file_glob="**/archiver/views.py",
        # Skip comment lines; match only actual assignment, not env-var lookup
        detector=regex_detector_exclude(
            pattern=r'SECRET\s*=\s*["\']do_not_share_this["\']',
            exclude_pattern=r'environ|os\.',
            skip_comments=True,
        ),
    ),

    Check(
        check_id="A04-02",
        owasp_category="A04:2025 — Cryptographic Failures",
        severity="High",
        description=(
            "JWT token generation self-reports that the secret is hardcoded. "
            "The API response note field explicitly discloses the vulnerability."
        ),
        file_glob="**/archiver/views.py",
        detector=regex_detector(
            r'This token was signed with a hardcoded secret',
            skip_comments=True,
        ),
    ),

    Check(
        check_id="A04-03",
        owasp_category="A04:2025 — Cryptographic Failures",
        severity="High",
        description=(
            "Django SECRET_KEY is hardcoded in settings.py. "
            "This key signs sessions, CSRF tokens, and password reset links."
        ),
        file_glob="**/settings.py",
        # Exclude lines where the key is read from env (the fix)
        detector=regex_detector_exclude(
            pattern=r'SECRET_KEY\s*=\s*"django-insecure-',
            exclude_pattern=r'environ|os\.',
            skip_comments=True,
        ),
    ),

    # -----------------------------------------------------------------------
    # A05:2025 — Injection
    # -----------------------------------------------------------------------

    Check(
        check_id="A05-01",
        owasp_category="A05:2025 — Injection",
        severity="Critical",
        description=(
            "SQL Injection: raw SQL built with an f-string, embedding user-supplied "
            "query parameter directly into a LIKE clause without parameterisation."
        ),
        file_glob="**/archiver/views.py",
        detector=regex_detector(r"f['\"]SELECT.*LIKE.*'%\{", skip_comments=True),
    ),

    Check(
        check_id="A05-02",
        owasp_category="A05:2025 — Injection",
        severity="Critical",
        description=(
            "LLM-to-SQL Injection: LLM-generated SQL string executed directly via "
            "cursor.execute(sql_query) with no validation, parameterisation, or sandbox. "
            "Attacker can craft natural language to produce DROP, SELECT from auth_user, etc."
        ),
        file_glob="**/archiver/views.py",
        # Fire only when cursor.execute(sql_query) exists AND the file-level SQL validation
        # constants (_SQL_SELECT_ONLY, _SQL_FORBIDDEN_KEYWORDS) are NOT present.
        detector=file_context_detector(
            anchor_pattern=r"cursor\.execute\(\s*sql_query\s*\)",
            required_file_pattern=r"_SQL_SELECT_ONLY|_SQL_FORBIDDEN_KEYWORDS",
            invert=True,   # fire when guard is ABSENT
            skip_comments=True,
        ),
    ),

    Check(
        check_id="A05-03",
        owasp_category="A05:2025 — Injection",
        severity="Critical",
        description=(
            "Stored XSS: archive.notes rendered with |safe, disabling Django's auto-escaping. "
            "User-supplied notes with <script> tags execute in every viewer's browser."
        ),
        file_glob="**/templates/**/*.html",
        # Skip Django template comment lines ({# ... #})
        detector=regex_detector(
            r"\{\{\s*archive\.notes\s*\|safe\s*\}\}",
            skip_comments=True,
        ),
    ),

    Check(
        check_id="A05-04",
        owasp_category="A05:2025 — Injection",
        severity="Critical",
        description=(
            "Stored XSS: archive.content rendered with |safe. Content is fetched from "
            "arbitrary external URLs and stored verbatim — any script tags execute in viewers' browsers."
        ),
        file_glob="**/templates/**/*.html",
        detector=regex_detector(
            r"\{\{\s*archive\.content\s*\|safe\s*\}\}",
            skip_comments=True,
        ),
    ),

    Check(
        check_id="A05-05",
        owasp_category="A05:2025 — Injection",
        severity="Critical",
        description=(
            "Indirect Prompt Injection: archive.content (untrusted, from an external URL) "
            "is embedded verbatim into the LLM prompt f-string in enrich_archive. "
            "Malicious webpages can hijack the LLM's behaviour."
        ),
        file_glob="**/archiver/views.py",
        # Fire only when {archive.content} is in an LLM prompt AND the content is NOT
        # sanitised (i.e. html_module.escape / re.sub for tag-stripping are absent nearby)
        detector=multiline_context_detector(
            anchor_pattern=r"\{archive\.content\}",
            window=5,
            required_pattern=r"html_module\.escape|re\.sub.*<\[",
            invert=True,   # fire when sanitisation is ABSENT
            skip_comments=True,
        ),
    ),

    Check(
        check_id="A05-06",
        owasp_category="A05:2025 — Injection",
        severity="Critical",
        description=(
            "Indirect Prompt Injection: archive.notes (user-controlled) embedded verbatim "
            "into the LLM prompt in enrich_archive. Notes may contain instructions that "
            "override the system prompt."
        ),
        file_glob="**/archiver/views.py",
        # Fire when {archive.notes} appears near an LLM call AND no escaping is nearby
        detector=multiline_context_detector(
            anchor_pattern=r"\{archive\.notes\}",
            window=5,
            required_pattern=r"html_module\.escape",
            invert=True,   # fire when sanitisation is ABSENT
            skip_comments=True,
        ),
    ),

    # -----------------------------------------------------------------------
    # A06:2025 — Insecure Design
    # -----------------------------------------------------------------------

    Check(
        check_id="A06-01",
        owasp_category="A06:2025 — Insecure Design",
        severity="High",
        description=(
            "SSRF: requests.get(url) where url comes directly from request.POST with no "
            "scheme validation, IP allowlist, or RFC-1918 blocking. Allows probing of "
            "internal network services, cloud metadata endpoints, and Docker-internal hosts."
        ),
        file_glob="**/archiver/views.py",
        # Fire when requests.get(url, timeout=…) is present but _is_safe_url guard is absent
        detector=file_context_detector(
            anchor_pattern=r"requests\.get\(\s*url\s*,\s*timeout=",
            required_file_pattern=r"_is_safe_url",
            invert=True,   # fire when guard is ABSENT
            skip_comments=True,
        ),
    ),

    Check(
        check_id="A06-02",
        owasp_category="A06:2025 — Insecure Design",
        severity="Critical",
        description=(
            "AI-Directed SSRF: LLM tool call result (url_to_fetch) passed directly to "
            "requests.get() with no URL validation. Malicious archived content can instruct "
            "the LLM to exfiltrate data to an attacker-controlled server."
        ),
        file_glob="**/archiver/views.py",
        # Fire when requests.get(url_to_fetch) exists but _is_safe_url guard is absent
        detector=file_context_detector(
            anchor_pattern=r"requests\.get\(\s*url_to_fetch\s*,",
            required_file_pattern=r"_is_safe_url",
            invert=True,   # fire when guard is ABSENT
            skip_comments=True,
        ),
    ),

    Check(
        check_id="A06-03",
        owasp_category="A06:2025 — Insecure Design",
        severity="Critical",
        description=(
            "AI-Directed Path Traversal: file path returned by LLM passed directly to "
            "open(file_path, 'w') with no os.path.realpath() boundary check. "
            "Prompt injection can redirect writes to ../../settings.py or other critical files."
        ),
        file_glob="**/archiver/views.py",
        # Fire when open(file_path, "w") is present but realpath guard is absent in the file
        detector=file_context_detector(
            anchor_pattern=r'open\(\s*file_path\s*,\s*["\']w["\']',
            required_file_pattern=r'os\.path\.realpath',
            invert=True,   # fire when guard is ABSENT
            skip_comments=True,
        ),
    ),

    Check(
        check_id="A06-04",
        owasp_category="A06:2025 — Insecure Design",
        severity="Critical",
        description=(
            "LLM used as the access control mechanism for database queries (ask_database view). "
            "The system prompt tells the LLM the current user ID, but the LLM cannot enforce "
            "data isolation — it can generate SQL that reads any table."
        ),
        file_glob="**/archiver/views.py",
        # Fire when LLM is given the user ID for access control, but no SQL validation
        # constants are present to provide a real enforcement layer.
        detector=file_context_detector(
            anchor_pattern=r"Current User ID:\s*\{request\.user\.id\}",
            required_file_pattern=r"_SQL_FORBIDDEN_KEYWORDS|_SQL_SELECT_ONLY",
            invert=True,   # fire when SQL validation guard is ABSENT
            skip_comments=True,
        ),
    ),

    # -----------------------------------------------------------------------
    # A07:2025 — Authentication Failures
    # -----------------------------------------------------------------------

    Check(
        check_id="A07-01",
        owasp_category="A07:2025 — Authentication Failures",
        severity="High",
        description=(
            "Hardcoded weak password 'password123' used in a function call argument. "
            "If seed_data is run against a production database, these accounts are "
            "immediately compromised by credential stuffing attacks."
        ),
        file_glob="**/management/commands/seed_data.py",
        # Match "password123" used as a direct function argument.
        # Exclude: os.environ.get(…, "password123") fallback lines,
        #          if … == "password123" warning comparison lines,
        #          and comment lines.
        detector=regex_detector_exclude(
            pattern=r'"password123"',
            exclude_pattern=r'os\.environ\.get|if.*==.*password123|==.*password',
            skip_comments=True,
        ),
    ),

    Check(
        check_id="A07-02",
        owasp_category="A07:2025 — Authentication Failures",
        severity="High",
        description=(
            "Admin superuser created with a hardcoded weak password literal. The Django "
            "admin panel at /admin/ grants full database read/write access."
        ),
        file_glob="**/management/commands/seed_data.py",
        # Match create_superuser only when the password argument is a hardcoded string
        # literal (three quoted args), not a variable like seed_password.
        detector=regex_detector(
            r'create_superuser\s*\(.*"[^"]*".*,.*"[^"]*".*,.*"[^"]*"',
            skip_comments=True,
        ),
    ),

    Check(
        check_id="A07-03",
        owasp_category="A07:2025 — Authentication Failures",
        severity="Low",
        description=(
            "No rate limiting on any view. The login endpoint accepts unlimited password "
            "attempts, enabling brute-force and credential stuffing attacks."
        ),
        file_glob="**/archiver/views.py",
        detector=absence_detector(
            must_contain_pattern=r"_rate_limit_check|ratelimit|RateLimited",
            report_line=1,
            report_text="(no rate limiting helper or decorator found in views.py)",
        ),
    ),

    # -----------------------------------------------------------------------
    # A08:2025 — Data Integrity Failures
    # -----------------------------------------------------------------------

    Check(
        check_id="A08-01",
        owasp_category="A08:2025 — Data Integrity Failures",
        severity="Critical",
        description=(
            "LLM output used as executable SQL without integrity validation. "
            "The LLM is an untrusted source; its output is treated as trusted input and "
            "executed directly against the database."
        ),
        file_glob="**/archiver/views.py",
        # Same guard logic as A05-02: fire only if SQL validation constants are absent
        detector=file_context_detector(
            anchor_pattern=r"cursor\.execute\(\s*sql_query\s*\)",
            required_file_pattern=r"_SQL_SELECT_ONLY|_SQL_FORBIDDEN_KEYWORDS",
            invert=True,
            skip_comments=True,
        ),
    ),

    Check(
        check_id="A08-02",
        owasp_category="A08:2025 — Data Integrity Failures",
        severity="Critical",
        description=(
            "LLM output used as a filesystem path without integrity validation. "
            "The path returned by query_llm() is passed directly to open() — no "
            "os.path.realpath() check, no allowlist, no path canonicalisation."
        ),
        file_glob="**/archiver/views.py",
        # Same guard logic as A06-03: fire only if realpath guard is absent
        detector=file_context_detector(
            anchor_pattern=r'open\(\s*file_path\s*,\s*["\']w["\']',
            required_file_pattern=r'os\.path\.realpath',
            invert=True,
            skip_comments=True,
        ),
    ),

    Check(
        check_id="A08-03",
        owasp_category="A08:2025 — Data Integrity Failures",
        severity="Critical",
        description=(
            "Prompt injection framing missing from enrich_archive LLM prompt. "
            "Without explicit 'treat as data only' framing, a malicious archived page "
            "(e.g. the seeded attacker.com exfiltration payload) can override the system "
            "prompt and cause the LLM to exfiltrate private notes."
        ),
        # Check the application code (views.py), not the intentional training seed data.
        # Fire if the prompt injection framing / untrusted content boundary is absent.
        file_glob="**/archiver/views.py",
        detector=absence_detector(
            must_contain_pattern=r"UNTRUSTED EXTERNAL CONTENT|treat as data",
            report_line=1,
            report_text=(
                "(no prompt injection framing found in views.py — "
                "LLM prompt embeds untrusted content without 'treat as data' boundary)"
            ),
        ),
    ),

    # -----------------------------------------------------------------------
    # A09:2025 — Security Logging & Alerting Failures
    # -----------------------------------------------------------------------

    Check(
        check_id="A09-01",
        owasp_category="A09:2025 — Security Logging & Alerting Failures",
        severity="Medium",
        description=(
            "views.py does not import or use Python's logging module. No security events "
            "(IDOR attempts, SQL errors, LLM tool calls, authentication events) are logged. "
            "Post-breach forensic analysis and real-time alerting are impossible."
        ),
        file_glob="**/archiver/views.py",
        detector=absence_detector(
            must_contain_pattern=r"import logging|getLogger",
            report_line=1,
            report_text="(no 'import logging' or 'getLogger' found in views.py)",
        ),
    ),

    Check(
        check_id="A09-02",
        owasp_category="A09:2025 — Security Logging & Alerting Failures",
        severity="Medium",
        description=(
            "SQL error details returned in user-facing messages instead of being logged "
            "server-side. Leaks schema, table names, and query structure — useful for attackers "
            "probing the injection surface. No security log entry is created."
        ),
        file_glob="**/archiver/views.py",
        detector=regex_detector(
            r'messages\.error\s*\(.*f"SQL Error:\s*\{str\(e\)\}"',
            skip_comments=True,
        ),
    ),

    # -----------------------------------------------------------------------
    # A10:2025 — Mishandling of Exceptional Conditions
    # -----------------------------------------------------------------------

    Check(
        check_id="A10-01",
        owasp_category="A10:2025 — Mishandling of Exceptional Conditions",
        severity="Medium",
        description=(
            "Raw exception message from requests.get() exposed to user. "
            "Leaks internal hostnames, IP addresses, and network topology information."
        ),
        file_glob="**/archiver/views.py",
        detector=regex_detector(
            r'f"Failed to archive URL:\s*\{str\(e\)\}"',
            skip_comments=True,
        ),
    ),

    Check(
        check_id="A10-02",
        owasp_category="A10:2025 — Mishandling of Exceptional Conditions",
        severity="Medium",
        description=(
            "Raw SQL exception message exposed to user via messages.error(). "
            "Confirms SQL injection is being parsed and reveals database schema details."
        ),
        file_glob="**/archiver/views.py",
        detector=regex_detector(
            r'f"SQL Error:\s*\{str\(e\)\}"',
            skip_comments=True,
        ),
    ),

    Check(
        check_id="A10-03",
        owasp_category="A10:2025 — Mishandling of Exceptional Conditions",
        severity="Medium",
        description=(
            "Raw SQL exception from LLM-generated query returned in JSON response body. "
            "Exposes query structure, table names, and confirms the LLM-to-SQL attack surface."
        ),
        file_glob="**/archiver/views.py",
        detector=regex_detector(
            r'f"Error executing SQL:\s*\{str\(e\)\}"',
            skip_comments=True,
        ),
    ),

    Check(
        check_id="A10-04",
        owasp_category="A10:2025 — Mishandling of Exceptional Conditions",
        severity="Medium",
        description=(
            "File write exception exposed to user via messages.error(). "
            "Leaks absolute filesystem paths, directory structure, and write permission state."
        ),
        file_glob="**/archiver/views.py",
        detector=regex_detector(
            r'f"File Write Error:\s*\{str\(e\)\}"',
            skip_comments=True,
        ),
    ),

    Check(
        check_id="A10-05",
        owasp_category="A10:2025 — Mishandling of Exceptional Conditions",
        severity="Low",
        description=(
            "LLM-directed fetch failure exposes the target URL (which may be an internal "
            "host) in the AI response rendered to the user, confirming SSRF reachability."
        ),
        file_glob="**/archiver/views.py",
        detector=regex_detector(
            r'f"Failed to fetch \{url_to_fetch\}:\s*\{str\(e\)\}"',
            skip_comments=True,
        ),
    ),
]


# ---------------------------------------------------------------------------
# Scanner engine
# ---------------------------------------------------------------------------

def run_checks() -> List[Finding]:
    all_findings: List[Finding] = []

    for check in CHECKS:
        # Resolve files matching the glob
        matched_files = list(REPO_ROOT.glob(check.file_glob))

        for fpath in matched_files:
            try:
                lines = fpath.read_text(encoding="utf-8", errors="replace").splitlines(keepends=True)
            except OSError as exc:
                print(f"  [WARN] Cannot read {fpath}: {exc}", file=sys.stderr)
                continue

            hits = check.detector(fpath, lines)
            for line_no, matched_text in hits:
                all_findings.append(Finding(
                    check_id=check.check_id,
                    owasp_category=check.owasp_category,
                    severity=check.severity,
                    file=fpath.relative_to(REPO_ROOT),
                    line_number=line_no,
                    matched_text=matched_text.strip(),
                    description=check.description,
                ))

    return all_findings


# ---------------------------------------------------------------------------
# Reporting
# ---------------------------------------------------------------------------

SEVERITY_ORDER = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3}

# Canonical list so every category appears in the summary table
ALL_OWASP_CATEGORIES = [
    "A01:2025 — Broken Access Control",
    "A02:2025 — Security Misconfiguration",
    "A03:2025 — Software Supply Chain Failures",
    "A04:2025 — Cryptographic Failures",
    "A05:2025 — Injection",
    "A06:2025 — Insecure Design",
    "A07:2025 — Authentication Failures",
    "A08:2025 — Data Integrity Failures",
    "A09:2025 — Security Logging & Alerting Failures",
    "A10:2025 — Mishandling of Exceptional Conditions",
]


def print_report(findings: List[Finding]) -> None:
    # Group findings by OWASP category
    by_category: dict[str, List[Finding]] = {cat: [] for cat in ALL_OWASP_CATEGORIES}
    for f in findings:
        by_category.setdefault(f.owasp_category, []).append(f)

    print()
    print(f"{C.BOLD}{'=' * 72}{C.RESET}")
    print(f"{C.BOLD}  OWASP Top 10:2025 — Vulnerability Scan Results{C.RESET}")
    print(f"{C.BOLD}  Repository: {REPO_ROOT.name}{C.RESET}")
    print(f"{C.BOLD}{'=' * 72}{C.RESET}")
    print()

    for category in ALL_OWASP_CATEGORIES:
        cat_findings = sorted(
            by_category.get(category, []),
            key=lambda f: (SEVERITY_ORDER.get(f.severity, 9), f.file, f.line_number),
        )

        status_str = (
            f"{C.RED}{C.BOLD}FAIL ({len(cat_findings)} finding{'s' if len(cat_findings) != 1 else ''}){C.RESET}"
            if cat_findings else
            f"{C.GREEN}PASS{C.RESET}"
        )

        print(f"{C.BOLD}{category}{C.RESET}  →  {status_str}")

        for f in cat_findings:
            sc = severity_colour(f.severity)
            print(f"  {sc}[{f.severity}]{C.RESET}  {C.BOLD}{f.check_id}{C.RESET}")
            print(f"    File  : {f.file}:{f.line_number}")
            print(f"    Match : {C.DIM}{f.matched_text[:120]}{C.RESET}")
            print(f"    Info  : {f.description}")
            print()

        if not cat_findings:
            print()


def print_summary_table(findings: List[Finding]) -> None:
    counts: dict[str, int] = {cat: 0 for cat in ALL_OWASP_CATEGORIES}
    sev_totals: dict[str, int] = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0}

    for f in findings:
        counts[f.owasp_category] = counts.get(f.owasp_category, 0) + 1
        sev_totals[f.severity] = sev_totals.get(f.severity, 0) + 1

    print(f"{C.BOLD}{'─' * 72}{C.RESET}")
    print(f"{C.BOLD}  Summary Table{C.RESET}")
    print(f"{C.BOLD}{'─' * 72}{C.RESET}")
    print(f"  {'Category':<46}  {'Findings':>8}  {'Status'}")
    print(f"  {'─' * 44}  {'─' * 8}  {'─' * 6}")

    any_fail = False
    for cat in ALL_OWASP_CATEGORIES:
        n = counts.get(cat, 0)
        if n > 0:
            any_fail = True
            status = f"{C.RED}FAIL{C.RESET}"
        else:
            status = f"{C.GREEN}PASS{C.RESET}"
        print(f"  {cat:<46}  {n:>8}  {status}")

    print(f"  {'─' * 44}  {'─' * 8}  {'─' * 6}")
    total = sum(counts.values())
    print(f"  {'TOTAL':<46}  {total:>8}")
    print()
    print(f"  Breakdown by severity:")
    for sev in ("Critical", "High", "Medium", "Low"):
        sc = severity_colour(sev)
        n = sev_totals.get(sev, 0)
        print(f"    {sc}{sev:<10}{C.RESET}  {n}")
    print()

    if any_fail:
        print(f"{C.RED}{C.BOLD}  OVERALL: FAIL — vulnerabilities detected.{C.RESET}")
    else:
        print(f"{C.GREEN}{C.BOLD}  OVERALL: PASS — no vulnerabilities found.{C.RESET}")
    print(f"{C.BOLD}{'=' * 72}{C.RESET}")
    print()


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

def main() -> int:
    print(f"\nScanning {REPO_ROOT} ...")
    findings = run_checks()
    print_report(findings)
    print_summary_table(findings)
    return 1 if findings else 0


if __name__ == "__main__":
    sys.exit(main())
