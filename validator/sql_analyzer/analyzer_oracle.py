# analyzer_oracle.py
from validator.sql_analyzer.analyzer_base import BaseDialectAnalyzer, SQLDialect, strip_comments, safe_parse_one, AnalyzerContext
from validator.sql_analyzer.sql_heuristics import detect_sargability, extract_subqueries, extract_group_by, extract_order_by
from sqlglot import exp

class OracleAnalyzer(BaseDialectAnalyzer):
    def analyze(self, sql: str, ctx: AnalyzerContext) -> dict:
        clean = strip_comments(sql)
        parsed = safe_parse_one(clean, SQLDialect.ORACLE)
        recs = []
        score = 100

        if not parsed:
            return {"mode":"ORACLE","average_score":100,"details":[],"recommendations":["Parsing failed"]}

        if parsed.find(exp.Star):
            score -= 15
            recs.append("Avoid SELECT *.")

        if parsed.find(exp.Select) and not parsed.find(exp.Where):
            score -= 12
            recs.append("Missing WHERE → Full scan.")

        for ns in detect_sargability(parsed):
            score -= 12
            recs.append(f"Non-sargable: {ns}")

        if extract_subqueries(parsed):
            recs.append("Subqueries present.")

        if extract_group_by(parsed):
            recs.append("GROUP BY → heavy aggregation.")

        if extract_order_by(parsed):
            recs.append("ORDER BY → sorting cost.")

        return {
            "mode":"ORACLE",
            "average_score":score,
            "details":[{"statement":clean,"score":score,"recommendations":recs}],
            "recommendations":recs
        }
