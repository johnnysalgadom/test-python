from core.constants import PHP_LANG
import re
from typing import List
from .base_analyzer import BaseCodeAnalyzer


class PHPAnalyzer(BaseCodeAnalyzer):
    language = PHP_LANG

    CLASS_PATTERN = re.compile(r"\bclass\s+(\w+)")
    FUNCTION_PATTERN = re.compile(r"\bfunction\s+(\w+)\s*\(")

    SQL_INJECTION_PATTERNS = [
        r"\$sql\s*=\s*\".*SELECT.*\"\s*\.\s*\$",
        r"mysqli_query\s*\(.*\.\s*\$",
        r"->query\s*\(.*\.\s*\$",
        r"PDO\s*\(.*\)",
    ]

    WEAK_HASHES = ["md5(", "sha1("]

    def analyze(self, code: str) -> dict:
        findings: List[dict] = []
        lines = code.splitlines()

        current_class = None
        current_function = None

        # ======================================================
        # 1) Security rules (line-level)
        # ======================================================
        for idx, line in enumerate(lines, start=1):
            stripped = line.strip()

            # -------------------------------
            # Detect class
            # -------------------------------
            class_match = self.CLASS_PATTERN.search(stripped)
            if class_match:
                current_class = class_match.group(1)
                current_function = None

            # -------------------------------
            # Detect function
            # -------------------------------
            func_match = self.FUNCTION_PATTERN.search(stripped)
            if func_match:
                current_function = func_match.group(1)

            location = {
                "type": "function" if current_function else "class" if current_class else "module",
                "name": current_function or current_class,
                "snippet": stripped[:200] if stripped else None,
            }

            # -------------------------------
            # RCE: eval / assert / create_function
            # -------------------------------
            if re.search(r"\beval\s*\(", stripped):
                self._add_finding(
                    findings,
                    "Use of eval() detected — may allow arbitrary PHP code execution.",
                    severity="critical",
                    category="security",
                    owasp="A03:2021 - Injection",
                    recommendation="Avoid eval(); use safer alternatives.",
                    line=idx,
                    rule_id="CODE_SEC_EVAL",
                    location=location,
                )

            if re.search(r"\bassert\s*\(.+\)", stripped):
                self._add_finding(
                    findings,
                    "Use of assert() with dynamic content may lead to code execution.",
                    severity="high",
                    category="security",
                    owasp="A03:2021 - Injection",
                    recommendation="Do not use assert() with user-controlled data.",
                    line=idx,
                    rule_id="CODE_SEC_ASSERT",
                    location=location,
                )

            if "create_function(" in stripped:
                self._add_finding(
                    findings,
                    "Use of create_function() detected — deprecated and unsafe.",
                    severity="medium",
                    category="security",
                    owasp="A03:2021 - Injection",
                    recommendation="Use anonymous functions (closures).",
                    line=idx,
                    rule_id="CODE_SEC_CREATE_FUNCTION",
                    location=location,
                )

            # -------------------------------
            # File inclusion (LFI/RFI)
            # -------------------------------
            if re.search(
                r"(include|require|include_once|require_once)\s*\(\s*\$_(GET|POST|REQUEST|COOKIE)",
                stripped,
            ):
                self._add_finding(
                    findings,
                    "Dynamic file inclusion using user input detected.",
                    severity="critical",
                    category="security",
                    owasp="A01:2021 - Broken Access Control",
                    recommendation="Never include files directly from user input. Use whitelists.",
                    line=idx,
                    rule_id="CODE_FILE_INCLUSION",
                    location=location,
                )

            # -------------------------------
            # SQL Injection
            # -------------------------------
            for pattern in self.SQL_INJECTION_PATTERNS:
                if re.search(pattern, stripped, re.IGNORECASE):
                    self._add_finding(
                        findings,
                        "Possible SQL Injection — query built via string concatenation.",
                        severity="critical",
                        category="security",
                        owasp="A03:2021 - Injection",
                        recommendation="Use prepared statements and bound parameters.",
                        line=idx,
                        rule_id="CODE_SQL_INJECTION",
                        location=location,
                    )
                    break

            # -------------------------------
            # XSS
            # -------------------------------
            if re.search(r"(echo|print)\s+\$_(GET|POST|REQUEST|COOKIE)\[", stripped):
                self._add_finding(
                    findings,
                    "Possible XSS — user input echoed without encoding.",
                    severity="high",
                    category="security",
                    owasp="A03:2021 - Injection",
                    recommendation="Escape output using htmlspecialchars().",
                    line=idx,
                    rule_id="CODE_XSS",
                    location=location,
                )

            if "htmlspecialchars(" in stripped and "ENT_QUOTES" not in stripped:
                self._add_finding(
                    findings,
                    "htmlspecialchars() used without ENT_QUOTES.",
                    severity="medium",
                    category="security",
                    owasp="A03:2021 - Injection",
                    recommendation="Use htmlspecialchars($var, ENT_QUOTES, 'UTF-8').",
                    line=idx,
                    rule_id="CODE_SEC_HTMLSPECIALCHARS",
                    location=location,
                )

            # -------------------------------
            # Weak hashes
            # -------------------------------
            if any(w in stripped.lower() for w in self.WEAK_HASHES):
                self._add_finding(
                    findings,
                    "Weak hash function detected (MD5/SHA1).",
                    severity="medium",
                    category="security",
                    owasp="A02:2021 - Cryptographic Failures",
                    recommendation="Use password_hash() or stronger algorithms.",
                    line=idx,
                    rule_id="CODE_WEAK_HASHES",
                    location=location,
                )

            # -------------------------------
            # Cookie flags
            # -------------------------------
            if "setcookie(" in stripped and (
                "httponly" not in stripped.lower() or "secure" not in stripped.lower()
            ):
                self._add_finding(
                    findings,
                    "Cookie created without Secure or HttpOnly flags.",
                    severity="medium",
                    category="security",
                    owasp="A05:2021 - Security Misconfiguration",
                    recommendation="Always set Secure and HttpOnly flags.",
                    line=idx,
                    rule_id="CODE_COOKIE_FLAG",
                    location=location,
                )

        # ======================================================
        # 2) Clean code (global)
        # ======================================================
        if re.search(r"\b(var_dump|print_r)\s*\(", code):
            self._add_finding(
                findings,
                "Debug functions left in production code.",
                severity="low",
                category="clean_code",
                recommendation="Remove debug calls or use proper logging.",
                line=None,
                rule_id="CODE_CLEAN_DEBUG_PRINT",
                location={
                    "type": "module",
                    "name": None,
                    "snippet": None,
                },
            )

        # ======================================================
        # 3) Performance (global)
        # ======================================================
        if re.search(r"for\s*\(.*count\(", code):
            self._add_finding(
                findings,
                "Loop uses count() in condition repeatedly.",
                severity="low",
                category="performance",
                recommendation="Store count() result before the loop.",
                line=None,
                rule_id="CODE_PERF_COUNT_IN_LOOP",
                location={
                    "type": "module",
                    "name": None,
                    "snippet": None,
                },
            )

        if len(re.findall(r"for\s*\(.*\)\s*\{[\s\S]*?for\s*\(", code)) > 0:
            self._add_finding(
                findings,
                "Nested loops detected — possible O(n²) complexity.",
                severity="medium",
                category="performance",
                recommendation="Optimize algorithm or reduce nested iterations.",
                line=None,
                rule_id="CODE_PERF_NESTED_LOOP_PHP",
                location={
                    "type": "module",
                    "name": None,
                    "snippet": None,
                },
            )

        # ======================================================
        # Score & summary
        # ======================================================
        score = self._calculate_score(findings)
        summary = self._build_summary(findings)

        return {
            "language": self.language,
            "score": score,
            "findings": findings,
            "summary": summary,
        }
