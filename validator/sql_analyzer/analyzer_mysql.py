# analyzer_mysql.py
from validator.sql_analyzer.analyzer_base import BaseDialectAnalyzer, SQLDialect, strip_comments, safe_parse_one, AnalyzerContext
from validator.sql_analyzer.sql_heuristics import (
    extract_group_by,
    extract_order_by,
    detect_sargability,
    extract_subqueries,
)
from sqlglot import exp

class MySQLAnalyzer(BaseDialectAnalyzer):
    def __init__(self):
        self.w = {
            "select_star": 15,
            "missing_where": 10,
            "non_sargable": 12,
            "subquery": 6,
            "missing_index": 10,
            "order_by_cost": 6,
            "group_by_cost": 4,
        }

    def analyze(self, sql: str, ctx: AnalyzerContext) -> dict:
        clean = strip_comments(sql)
        parsed = safe_parse_one(clean, SQLDialect.MYSQL)

        if not parsed:
            return {"mode": "MYSQL","average_score":100,"details":[],"recommendations":["Parsing failed"]}

        recs = []
        score = 100

        if parsed.find(exp.Star):
            score -= self.w["select_star"]
            recs.append("Avoid SELECT *.")

        if parsed.find(exp.Select) and not parsed.find(exp.Where):
            score -= self.w["missing_where"]
            recs.append("Query without WHERE.")

        for ns in detect_sargability(parsed):
            score -= self.w["non_sargable"]
            recs.append(f"Non-sargable: {ns}")

        if extract_subqueries(parsed):
            score -= self.w["subquery"]
            recs.append("Subqueries detected.")

        if extract_order_by(parsed):
            score -= self.w["order_by_cost"]
            recs.append("ORDER BY requires sorting.")

        if extract_group_by(parsed):
            score -= self.w["group_by_cost"]
            recs.append("GROUP BY aggregation.")

        score = max(0, min(100, score))
        return {
            "mode": "MYSQL",
            "average_score": score,
            "details": [{
                "statement": clean,
                "score": score,
                "recommendations": recs,
            }],
            "recommendations": recs
        }
