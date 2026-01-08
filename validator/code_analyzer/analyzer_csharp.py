from core.constants import CSHARP_LANG
import re
from typing import List
from .base_analyzer import BaseCodeAnalyzer


class CSharpAnalyzer(BaseCodeAnalyzer):
    language = CSHARP_LANG

    CLASS_PATTERN = re.compile(r"\bclass\s+(\w+)")
    METHOD_PATTERN = re.compile(
        r"\b(public|private|protected|internal)\s+[\w\<\>\[\]]+\s+(\w+)\s*\("
    )

    def analyze(self, code: str) -> dict:
        findings: List[dict] = []
        lines = code.splitlines()

        current_class = None
        current_method = None

        # ======================================================
        # 1) Security rules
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
                "snippet": stripped[:200],
            }

            # -------------------------------
            # SQL Injection (SqlCommand)
            # -------------------------------
            if re.search(r"new\s+SqlCommand\s*\(\".*\" *\+ *", stripped):
                self._add_finding(
                    findings,
                    "SqlCommand built via string concatenation.",
                    severity="critical",
                    category="security",
                    owasp="A03:2021 - Injection",
                    recommendation="Use parameterized queries (SqlParameter).",
                    line=idx,
                    rule_id="CODE_SQL_INJECTION",
                    location=location,
                )

            if re.search(r"CommandText\s*\+=\s*\".*\" *\+ *", stripped):
                self._add_finding(
                    findings,
                    "CommandText concatenation may allow SQL Injection.",
                    severity="critical",
                    category="security",
                    owasp="A03:2021 - Injection",
                    recommendation="Avoid modifying CommandText with user input.",
                    line=idx,
                    rule_id="CODE_SQL_INJECTION_CMDTEXT",
                    location=location,
                )

            # -------------------------------
            # XSS
            # -------------------------------
            if re.search(r"Response\.Write\s*\(", stripped) and "HtmlEncode" not in stripped:
                self._add_finding(
                    findings,
                    "Response.Write() may output unencoded user data (XSS risk).",
                    severity="high",
                    category="security",
                    owasp="A03:2021 - Injection",
                    recommendation="Encode output using HtmlEncode or TagHelpers.",
                    line=idx,
                    rule_id="CODE_XSS",
                    location=location,
                )

            if "@Html.Raw" in stripped:
                self._add_finding(
                    findings,
                    "Html.Raw used — content will not be encoded.",
                    severity="medium",
                    category="security",
                    owasp="A03:2021 - Injection",
                    recommendation="Avoid Html.Raw unless content is trusted.",
                    line=idx,
                    rule_id="CODE_XSS_HTML_RAW",
                    location=location,
                )

            # -------------------------------
            # Weak hashes
            # -------------------------------
            if "MD5CryptoServiceProvider" in stripped or "SHA1Managed" in stripped:
                self._add_finding(
                    findings,
                    "Weak hashing algorithm used (MD5/SHA1).",
                    severity="medium",
                    category="security",
                    owasp="A02:2021 - Cryptographic Failures",
                    recommendation="Use SHA256 or stronger hashing algorithms.",
                    line=idx,
                    rule_id="CODE_WEAK_HASHES",
                    location=location,
                )

            # -------------------------------
            # Insecure deserialization
            # -------------------------------
            if "BinaryFormatter" in stripped:
                self._add_finding(
                    findings,
                    "BinaryFormatter used — insecure deserialization risk.",
                    severity="high",
                    category="security",
                    owasp="A08:2021 - Software and Data Integrity Failures",
                    recommendation="Use System.Text.Json or Newtonsoft.Json.",
                    line=idx,
                    rule_id="CODE_INSECURE_DES",
                    location=location,
                )

            # -------------------------------
            # Command injection
            # -------------------------------
            if "Process.Start(" in stripped and "+" in stripped:
                self._add_finding(
                    findings,
                    "Process.Start() with concatenated input — possible command injection.",
                    severity="high",
                    category="security",
                    owasp="A03:2021 - Injection",
                    recommendation="Avoid OS command construction from user input.",
                    line=idx,
                    rule_id="CODE_COMMAND_INJECTION",
                    location=location,
                )

            # -------------------------------
            # Empty catch
            # -------------------------------
            if re.match(r"^catch\s*\(.*\)\s*\{\s*\}", stripped) or stripped == "catch {":
                self._add_finding(
                    findings,
                    "Empty catch block — exceptions are ignored.",
                    severity="medium",
                    category="clean_code",
                    owasp="A09:2021 - Security Logging and Monitoring Failures",
                    recommendation="Log or handle exceptions properly.",
                    line=idx,
                    rule_id="CODE_EMPTY_CACHE",
                    location=location,
                )

        # ======================================================
        # 2) Clean Code & Performance (global findings)
        # ======================================================
        if re.search(r"\bConsole\.WriteLine\s*\(", code):
            self._add_finding(
                findings,
                "Console.WriteLine used for logging.",
                severity="low",
                category="clean_code",
                recommendation="Use a logging framework (Serilog, NLog, ILogger).",
                line=None,
                rule_id="CODE_CLEAN_CONSOLE_LOG",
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
                recommendation="Optimize algorithm or data structures.",
                line=None,
                rule_id="CODE_PERF_NESTED_LOOPS",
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
