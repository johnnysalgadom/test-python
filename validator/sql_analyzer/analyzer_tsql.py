# analyzer_tsql.py
from validator.sql_analyzer.analyzer_base import BaseDialectAnalyzer, SQLDialect, strip_comments, safe_parse_one, AnalyzerContext
from validator.sql_analyzer.sql_heuristics import (
    extract_joins,
    extract_group_by,
    extract_order_by,
    detect_sargability,
    extract_subqueries,
    has_correlated_subquery,
)
from sqlglot import exp

class TSQLAnalyzer(BaseDialectAnalyzer):
    def __init__(self):
        self.w = {
            "select_star": 15,
            "missing_where": 12,
            "cross_join": 25,
            "join_without_on": 18,
            "non_sargable": 14,
            "weak_filter": 8,
            "subquery": 8,
            "correlated_subquery": 15,
            "missing_index": 10,
            "order_by_cost": 5,
            "group_by_cost": 4,
        }

    def extract_statements(self, sql: str):
        stmts = []
        acc = []
        depth = 0
        in_string = False
        char = None

        for ch in sql:
            if ch in ("'", '"'):
                in_string = not in_string
            if not in_string:
                if ch == "(":
                    depth += 1
                elif ch == ")":
                    depth -= 1
            if ch == ";" and depth == 0 and not in_string:
                s = "".join(acc).strip()
                if s:
                    stmts.append(s)
                acc = []
            else:
                acc.append(ch)

        rest = "".join(acc).strip()
        if rest:
            stmts.append(rest)
        return stmts

    def analyze_statement(self, stmt: str, ctx: AnalyzerContext, indexed: dict):
        s = strip_comments(stmt)
        parsed = safe_parse_one(s, SQLDialect.TSQL)
        if not parsed:
            return {"score": 100, "statement": stmt, "recommendations": ["Parsing failed"]}

        recs = []
        score = 100

        # SELECT *
        if parsed.find(exp.Star):
            score -= self.w["select_star"]
            recs.append("Avoid SELECT *.")

        # Missing WHERE
        if parsed.find(exp.Select) and not parsed.find(exp.Where):
            score -= self.w["missing_where"]
            recs.append("Query without WHERE → table scan possible.")

        # JOINS
        for j in extract_joins(parsed):
            if j["kind"] == "CROSS":
                score -= self.w["cross_join"]
                recs.append("CROSS JOIN is expensive.")
            if j["on"] is None:
                score -= self.w["join_without_on"]
                recs.append("JOIN without ON → Cartesian product risk.")

        # Non-sargable
        for ns in detect_sargability(parsed):
            score -= self.w["non_sargable"]
            recs.append(f"Non-sargable condition: {ns}")

        # Subqueries
        subs = extract_subqueries(parsed)
        if subs:
            score -= self.w["subquery"]
            recs.append("Subquery detected.")

        # Correlated subquery
        if has_correlated_subquery(parsed):
            score -= self.w["correlated_subquery"]
            recs.append("Correlated subquery detected.")

        # ORDER BY / GROUP BY
        if extract_order_by(parsed):
            score -= self.w["order_by_cost"]
            recs.append("ORDER BY may require sorting.")

        if extract_group_by(parsed):
            score -= self.w["group_by_cost"]
            recs.append("GROUP BY may need hash/aggregation.")

        # Index suggestions
        for c in parsed.find_all(exp.Column):
            table = (c.table or "").lower()
            col = c.name.lower()
            if table and (table, col) not in indexed:
                score -= self.w["missing_index"]
                recs.append(f"Missing index suggestion: {table}.{col}")

        score = max(0, min(100, score))
        return {"score": score, "statement": stmt, "recommendations": list(dict.fromkeys(recs))}

    def analyze(self, sql: str, ctx: AnalyzerContext) -> dict:
        clean = strip_comments(sql)
        stmts = self.extract_statements(clean)

        indexed = {}
        if ctx.engine and ctx.enable_metadata:
            indexed = {}  # Future

        results = []
        recs = []
        scores = []

        for st in stmts:
            r = self.analyze_statement(st, ctx, indexed)
            results.append(r)
            recs.extend(r["recommendations"])
            scores.append(r["score"])

        avg = sum(scores) / len(scores) if scores else 100
        return {
            "mode": "TSQL",
            "average_score": round(avg, 2),
            "details": results,
            "recommendations": list(dict.fromkeys(recs)),
        }
