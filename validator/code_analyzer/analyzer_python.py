from core.constants import PYTHON_LANG
import re
from typing import List
from .base_analyzer import BaseCodeAnalyzer


class PythonAnalyzer(BaseCodeAnalyzer):
    language = PYTHON_LANG

    DANGEROUS_FUNCS = [
        "eval(",
        "exec(",
        "os.system(",
        "subprocess.Popen(",
        "subprocess.run(",
    ]

    SQL_INJECTION_PATTERNS = [
        r"(SELECT|INSERT|UPDATE|DELETE).+\+.+",
        r"cursor\.execute\(.+\+.+\)",
        r"f[\"'].*(SELECT|INSERT|UPDATE|DELETE).*{.+}.*[\"']",
        r"\.format\(.+\)",
    ]

    XSS_PATTERNS = [
        r"render_template\(.+=", 
        r"\|\s*safe",
        r"return\s+['\"].*<.*>.*['\"]",
    ]

    WEAK_HASHES = ["md5(", "sha1("]

    # ======================================================
    # Helper: detect function / class context
    # ======================================================
    def _detect_context(self, lines: List[str], idx: int) -> dict:
        """
        Walk backwards to find enclosing function or class.
        """
        for i in range(idx - 1, -1, -1):
            line = lines[i].strip()

            if line.startswith("def "):
                name = line.split("def ")[1].split("(")[0]
                return {
                    "type": "function",
                    "name": name,
                }

            if line.startswith("class "):
                name = line.split("class ")[1].split("(")[0].split(":")[0]
                return {
                    "type": "class",
                    "name": name,
                }

        return {
            "type": "module",
            "name": None,
        }

    def analyze(self, code: str) -> dict:
        findings: List[dict] = []
        lines = code.splitlines()

        # ======================================================
        # 1) Security & Quality rules (line-level)
        # ======================================================
        for idx, line in enumerate(lines, start=1):
            stripped = line.strip()
            context = self._detect_context(lines, idx - 1)

            location = {
                **context,
                "snippet": stripped[:200] if stripped else None,
            }

            # -------------------------------
            # RCE: eval / exec
            # -------------------------------
            if "eval(" in stripped:
                self._add_finding(
                    findings,
                    "Use of eval() detected — may allow arbitrary code execution.",
                    severity="critical",
                    category="security",
                    owasp="A03:2021 - Injection",
                    recommendation="Avoid eval(); use ast.literal_eval or safe parsers.",
                    line=idx,
                    rule_id="CODE_EVAL",
                    location=location,
                )

            if "exec(" in stripped:
                self._add_finding(
                    findings,
                    "Use of exec() detected — may allow arbitrary code execution.",
                    severity="critical",
                    category="security",
                    owasp="A03:2021 - Injection",
                    recommendation="Avoid exec(); refactor to safer alternatives.",
                    line=idx,
                    rule_id="CODE_EXEC",
                    location=location,
                )

            # -------------------------------
            # XSS
            # -------------------------------
            for pattern in self.XSS_PATTERNS:
                if re.search(pattern, stripped):
                    self._add_finding(
                        findings,
                        "Possible XSS vulnerability — data rendered without sanitization.",
                        severity="high",
                        category="security",
                        owasp="A07:2021 - Identification & Injection",
                        recommendation="Escape output and sanitize user input.",
                        line=idx,
                        rule_id="CODE_XSS",
                        location=location,
                    )
                    break

            # -------------------------------
            # SQL Injection
            # -------------------------------
            for pattern in self.SQL_INJECTION_PATTERNS:
                if re.search(pattern, stripped, re.IGNORECASE):
                    self._add_finding(
                        findings,
                        "Possible SQL Injection — unsafe string concatenation detected.",
                        severity="critical",
                        category="security",
                        owasp="A03:2021 - Injection",
                        recommendation="Use parameterized queries.",
                        line=idx,
                        rule_id="CODE_SQL_INJECTION",
                        location=location,
                    )
                    break

            # -------------------------------
            # Weak hashing
            # -------------------------------
            if any(w in stripped.lower() for w in self.WEAK_HASHES):
                self._add_finding(
                    findings,
                    "Weak hashing algorithm detected (MD5/SHA1).",
                    severity="medium",
                    category="security",
                    owasp="A02:2021 - Cryptographic Failures",
                    recommendation="Use SHA-256 or stronger algorithms.",
                    line=idx,
                    rule_id="CODE_WEAK_HASHES",
                    location=location,
                )

            # -------------------------------
            # Insecure tempfile
            # -------------------------------
            if "tempfile.mktemp(" in stripped:
                self._add_finding(
                    findings,
                    "Insecure temporary file creation using tempfile.mktemp().",
                    severity="medium",
                    category="security",
                    owasp="A05:2021 - Security Misconfiguration",
                    recommendation="Use NamedTemporaryFile() or mkstemp().",
                    line=idx,
                    rule_id="CODE_INSECURE_TEMPFILE",
                    location=location,
                )

            # -------------------------------
            # Infinite loop (DoS)
            # -------------------------------
            if re.search(r"while\s+True\s*:", stripped):
                self._add_finding(
                    findings,
                    "Possible infinite loop — may cause Denial of Service.",
                    severity="high",
                    category="performance",
                    owasp="A06:2021 - Vulnerable & Inefficient Design",
                    recommendation="Ensure exit conditions or timeouts.",
                    line=idx,
                    rule_id="CODE_INFINITE_LOOP",
                    location=location,
                )

            # -------------------------------
            # ReDoS
            # -------------------------------
            if "re.compile(" in stripped and "timeout=" not in stripped:
                self._add_finding(
                    findings,
                    "Regex compiled without timeout — potential ReDoS.",
                    severity="high",
                    category="security",
                    owasp="A06:2021 - Vulnerable Design",
                    recommendation="Add timeout parameter to regex.",
                    line=idx,
                    rule_id="CODE_REDOS",
                    location=location,
                )

            # -------------------------------
            # Hardcoded secrets
            # -------------------------------
            if re.search(
                r"(password|pwd|secret|token)\s*=\s*['\"].+['\"]",
                stripped,
                re.IGNORECASE,
            ):
                self._add_finding(
                    findings,
                    "Hardcoded credential detected.",
                    severity="high",
                    category="security",
                    owasp="A02:2021 - Cryptographic Failures",
                    recommendation="Move secrets to environment variables or secret manager.",
                    line=idx,
                    rule_id="CODE_HARCODED_SECRET",
                    location=location,
                )

        # ======================================================
        # 2) Clean Code & Performance (global findings)
        # ======================================================
        if re.search(r"^\s*print\(", code, re.MULTILINE):
            self._add_finding(
                findings,
                "Using print() for logging.",
                severity="low",
                category="clean_code",
                recommendation="Use logging module instead of print().",
                rule_id="CODE_CLEAN_PRINT",
                line=None,
                location={
                    "type": "module",
                    "name": None,
                    "snippet": None,
                },
            )

        if len(re.findall(r"for\s+.+:\s*?\n\s+for\s+.+:", code)) > 0:
            self._add_finding(
                findings,
                "Nested loop detected — possible O(n²) complexity.",
                severity="medium",
                category="performance",
                recommendation="Optimize algorithm or refactor nested loops.",
                rule_id="CODE_PERF_NESTED_FOR",
                line=None,
                location={
                    "type": "module",
                    "name": None,
                    "snippet": None,
                },
            )

        # ======================================================
        # 3) Score & Summary
        # ======================================================
        score = self._calculate_score(findings)
        summary = self._build_summary(findings)

        return {
            "language": self.language,
            "score": score,
            "findings": findings,
            "summary": summary,
        }
