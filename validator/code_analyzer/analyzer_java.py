from core.constants import JAVA_LANG
import re
from typing import List
from .base_analyzer import BaseCodeAnalyzer


class JavaAnalyzer(BaseCodeAnalyzer):
    language = JAVA_LANG

    CLASS_PATTERN = re.compile(r"\bclass\s+(\w+)")
    METHOD_PATTERN = re.compile(
        r"\b(public|private|protected)\s+[\w\<\>\[\]]+\s+(\w+)\s*\("
    )

    def analyze(self, code: str) -> dict:
        findings: List[dict] = []
        lines = code.splitlines()

        current_class = None
        current_method = None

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
                current_method = None

            # -------------------------------
            # Detect method
            # -------------------------------
            method_match = self.METHOD_PATTERN.search(stripped)
            if method_match:
                current_method = method_match.group(2)

            location = {
                "type": "method" if current_method else "class" if current_class else "module",
                "name": current_method or current_class,
                "snippet": stripped[:200] if stripped else None,
            }

            # -------------------------------
            # SQL Injection
            # -------------------------------
            if re.search(r"\bStatement\b", stripped) and "executeQuery(" in stripped and "+" in stripped:
                self._add_finding(
                    findings,
                    "SQL query built via string concatenation using Statement.",
                    severity="critical",
                    category="security",
                    owasp="A03:2021 - Injection",
                    recommendation="Use PreparedStatement with bind parameters.",
                    line=idx,
                    rule_id="CODE_SQL_INJECTION",
                    location=location,
                )

            if re.search(r"execute(Query|Update)\s*\(\".*\" *\+ *", stripped):
                self._add_finding(
                    findings,
                    "SQL query concatenates user-controlled data.",
                    severity="critical",
                    category="security",
                    owasp="A03:2021 - Injection",
                    recommendation="Use PreparedStatement and parameterized queries.",
                    line=idx,
                    rule_id="CODE_SQL_INJECTION_EXEC",
                    location=location,
                )

            # -------------------------------
            # Runtime.exec / ProcessBuilder
            # -------------------------------
            if "Runtime.getRuntime().exec(" in stripped:
                self._add_finding(
                    findings,
                    "Use of Runtime.getRuntime().exec() detected.",
                    severity="high",
                    category="security",
                    owasp="A03:2021 - Injection",
                    recommendation="Avoid OS command execution or strictly whitelist commands.",
                    line=idx,
                    rule_id="CODE_RUNTIME",
                    location=location,
                )

            if "new ProcessBuilder(" in stripped:
                self._add_finding(
                    findings,
                    "ProcessBuilder used — ensure user input is sanitized.",
                    severity="medium",
                    category="security",
                    owasp="A03:2021 - Injection",
                    recommendation="Sanitize and validate any user input used to build commands.",
                    line=idx,
                    rule_id="CODE_SEC_RCE_PROCESSBUILDER",
                    location=location,
                )

            # -------------------------------
            # XSS
            # -------------------------------
            if re.search(r"out\.print(ln)?\s*\(.*request\.getParameter\(", stripped):
                self._add_finding(
                    findings,
                    "User-controlled input written directly to response (possible XSS).",
                    severity="high",
                    category="security",
                    owasp="A03:2021 - Injection",
                    recommendation="HTML-encode user input before sending it to the browser.",
                    line=idx,
                    rule_id="CODE_XSS",
                    location=location,
                )

            if re.search(r"response\.getWriter\(\)\.write\(", stripped) and "escape" not in stripped.lower():
                self._add_finding(
                    findings,
                    "Response writes content without explicit escaping.",
                    severity="medium",
                    category="security",
                    owasp="A03:2021 - Injection",
                    recommendation="Use OWASP Java Encoder or equivalent escaping libraries.",
                    line=idx,
                    rule_id="CODE_XSS_WRITE",
                    location=location,
                )

            # -------------------------------
            # Insecure deserialization
            # -------------------------------
            if "ObjectInputStream" in stripped and "readObject(" in stripped:
                self._add_finding(
                    findings,
                    "ObjectInputStream.readObject() used — insecure deserialization risk.",
                    severity="high",
                    category="security",
                    owasp="A08:2021 - Software and Data Integrity Failures",
                    recommendation="Avoid Java native deserialization or strictly validate classes.",
                    line=idx,
                    rule_id="CODE_SEC_DESERIALIZATION",
                    location=location,
                )

            # -------------------------------
            # Weak hash
            # -------------------------------
            if "MessageDigest.getInstance(\"MD5\"" in stripped or "MessageDigest.getInstance(\"SHA1\"" in stripped:
                self._add_finding(
                    findings,
                    "Weak hash algorithm used (MD5/SHA1).",
                    severity="medium",
                    category="security",
                    owasp="A02:2021 - Cryptographic Failures",
                    recommendation="Use SHA-256+ and modern password hashing algorithms.",
                    line=idx,
                    rule_id="CODE_WEAK_HASHES",
                    location=location,
                )

            # -------------------------------
            # Empty catch / bad error handling
            # -------------------------------
            if re.match(r"^catch\s*\(.*\)\s*\{\s*\}", stripped):
                self._add_finding(
                    findings,
                    "Empty catch block — exceptions are silently ignored.",
                    severity="medium",
                    category="clean_code",
                    owasp="A09:2021 - Security Logging and Monitoring Failures",
                    recommendation="Log or handle the exception explicitly.",
                    line=idx,
                    rule_id="CODE_CLEAN_EMPTY_CATCH",
                    location=location,
                )

            if "e.printStackTrace(" in stripped:
                self._add_finding(
                    findings,
                    "Using printStackTrace() for error handling.",
                    severity="low",
                    category="clean_code",
                    recommendation="Use a proper logging framework.",
                    line=idx,
                    rule_id="CODE_CLEAN_PRINTSTACKTRACE",
                    location=location,
                )

        # ======================================================
        # 2) Performance & Clean Code (global findings)
        # ======================================================
        if re.search(r"for\s*\(.*\)\s*\{[\s\S]*?String\s+\w+\s*=\s*\"\";", code):
            self._add_finding(
                findings,
                "String concatenation inside loops detected.",
                severity="medium",
                category="performance",
                recommendation="Use StringBuilder instead of String concatenation.",
                line=None,
                rule_id="CODE_PERF_STRING_LOOP",
                location={
                    "type": "module",
                    "name": None,
                    "snippet": None,
                },
            )

        if len(re.findall(r"for\s*\(.*\)\s*\{[\s\S]*?for\s*\(", code)) > 0:
            self._add_finding(
                findings,
                "Nested loops detected — potential O(n²) complexity.",
                severity="medium",
                category="performance",
                recommendation="Optimize algorithm or data structures.",
                line=None,
                rule_id="CODE_PERF_STRING_LOOP",
                location={
                    "type": "module",
                    "name": None,
                    "snippet": None,
                },
            )

        # ======================================================
        # 3) Score & summary
        # ======================================================
        score = self._calculate_score(findings)
        summary = self._build_summary(findings)

        return {
            "language": self.language,
            "score": score,
            "findings": findings,
            "summary": summary,
        }
