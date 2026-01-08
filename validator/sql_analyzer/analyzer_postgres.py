# analyzer_postgres.py
from validator.sql_analyzer.analyzer_base import BaseDialectAnalyzer, SQLDialect, strip_comments, safe_parse_one, AnalyzerContext
from validator.sql_analyzer.sql_heuristics import detect_sargability, extract_subqueries, extract_order_by, extract_group_by
from sqlglot import exp
import re

class PostgresAnalyzer(BaseDialectAnalyzer):
    def __init__(self):
        self.w = {
            "select_star": 15,
            "missing_where": 12,
            "non_sargable": 12,
            "subquery": 8,
        }

    def analyze(self, sql: str, ctx: AnalyzerContext) -> dict:
        clean = strip_comments(sql)
        parsed = safe_parse_one(clean, SQLDialect.POSTGRES)
        if not parsed:
            return {"mode":"POSTGRES","average_score":100,"details":[],"recommendations":["Parsing failed"]}

        recs = []
        score = 100

        if parsed.find(exp.Star):
            score -= self.w["select_star"]
            recs.append("Avoid SELECT *.")

        if parsed.find(exp.Select) and not parsed.find(exp.Where):
            score -= self.w["missing_where"]
            recs.append("Missing WHERE clause.")

        for ns in detect_sargability(parsed):
            score -= self.w["non_sargable"]
            recs.append(f"Non-sargable: {ns}")

        if extract_subqueries(parsed):
            score -= self.w["subquery"]
            recs.append("Subqueries found.")

        if extract_order_by(parsed):
            recs.append("ORDER BY may cause Seq Scan.")

        if extract_group_by(parsed):
            recs.append("GROUP BY may require hashing.")

        return {
            "mode": "POSTGRES",
            "average_score": score,
            "details": [{
                "statement": clean,
                "score": score,
                "recommendations": recs,
            }],
            "recommendations": recs
        }
