# sql_heuristics.py
from sqlglot import exp

def extract_tables(parsed):
    tables = []
    for t in parsed.find_all(exp.Table):
        if t.name:
            tables.append(t.name.lower())
    return list(dict.fromkeys(tables))

def extract_joins(parsed):
    results = []
    for j in parsed.find_all(exp.Join):
        results.append({
            "kind": (j.args.get("kind") or "").upper(),
            "on": j.args.get("on"),
            "right": j.args.get("this"),
        })
    return results

def extract_filters(parsed):
    where = parsed.find(exp.Where)
    return where.sql() if where else None

def extract_group_by(parsed):
    g = parsed.find(exp.Group)
    return g.sql() if g else None

def extract_order_by(parsed):
    o = parsed.find(exp.Order)
    return o.sql() if o else None

def extract_subqueries(parsed):
    subs = []
    for s in parsed.find_all(exp.Subquery):
        subs.append(s.sql())
    return subs

def has_correlated_subquery(parsed):
    for s in parsed.find_all(exp.Subquery):
        cols_sub = list(s.find_all(exp.Column))
        cols_parent = list(parsed.find_all(exp.Column))
        for c in cols_sub:
            for pc in cols_parent:
                if pc is not c and c.name.lower() == pc.name.lower():
                    return True
    return False

def detect_sargability(parsed):
    issues = []
    non_sarg = {"upper", "lower", "substring", "coalesce", "convert", "cast"}

    for func in parsed.find_all(exp.Func):
        fname = func.name.lower()
        if fname in non_sarg:
            if isinstance(func.args.get("this"), exp.Column):
                issues.append(func.sql())

    for like in parsed.find_all(exp.Like):
        expr = like.args.get("expression")
        if isinstance(expr, exp.Literal):
            if expr.this.startswith("%"):
                issues.append("LIKE '%value'")

    return issues
