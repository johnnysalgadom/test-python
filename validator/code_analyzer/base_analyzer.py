from typing import List, Dict, Optional


SEVERITY_WEIGHTS = {
    "info": 0,
    "low": 3,
    "medium": 7,
    "high": 15,
    "critical": 25,
}


class BaseCodeAnalyzer:
    """
    Clase base para analizadores de código.
    Cada lenguaje extiende esta clase e implementa analyze().
    """

    language: str = "generic"

    def analyze(self, code: str) -> dict:
        """
        Debe ser implementado por cada subclase.

        Debe retornar:
        {
          "language": str,
          "score": int (0–100),
          "findings": [ { ... } ],
          "summary": str,
        }
        """
        raise NotImplementedError("Each analyzer must implement analyze()")

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------
    def _add_finding(
        self,
        findings,
        description,
        severity,
        category,
        recommendation=None,
        owasp=None,
        line=None,
        rule_id=None,
        location=None
    ):
        findings.append({
            "description": description,
            "severity": severity,
            "category": category,
            "recommendation": recommendation,
            "owasp": owasp,
            "line": line,
            "rule_id": rule_id,
            "location": location,
        })


    def _calculate_score(self, findings: List[Dict]) -> int:
        score = 100
        for f in findings:
            sev = f.get("severity", "medium")
            score -= SEVERITY_WEIGHTS.get(sev, 0)
        return max(0, min(100, score))

    def _build_summary(self, findings: List[Dict]) -> str:
        if not findings:
            return "No critical issues detected. Code looks clean from the current rule set."
        high_or_critical = [f for f in findings if f["severity"] in ("high", "critical")]
        if high_or_critical:
            return (
                f"{len(findings)} issues detected, including "
                f"{len(high_or_critical)} high/critical security or performance risks."
            )
        return f"{len(findings)} issues detected. Mostly low/medium severity improvement opportunities."
