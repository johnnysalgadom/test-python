# analyzer_base.py
from core.constants import DIALECT_POSTGRES, DIALECT_MYSQL, DIALECT_ORACLE, DIALECT_TSQL
import re
import sqlglot
from enum import Enum
from typing import Optional
from sqlglot import exp

# Dialect enum
class SQLDialect(str, Enum):
    TSQL = DIALECT_TSQL
    MYSQL = DIALECT_MYSQL
    POSTGRES = DIALECT_POSTGRES
    ORACLE = DIALECT_ORACLE

def strip_comments(sql: str) -> str:
    sql = re.sub(r"/\*.*?\*/", "", sql, flags=re.DOTALL)
    sql = re.sub(r"--.*?$", "", sql, flags=re.MULTILINE)
    return sql.strip()

def safe_parse_one(sql: str, dialect: SQLDialect) -> Optional[exp.Expression]:
    try:
        return sqlglot.parse_one(sql, read=dialect.value)
    except Exception:
        return None

def detect_dialect(sql: str) -> SQLDialect:
    sql_u = sql.upper()

    if any(x in sql_u for x in ["VARCHAR2", "NUMBER(", "DUAL", "ROWNUM"]):
        return SQLDialect.ORACLE
    if "::" in sql or "ILIKE" in sql_u:
        return SQLDialect.POSTGRES
    if "`" in sql or "AUTO_INCREMENT" in sql_u:
        return SQLDialect.MYSQL
    if " NVARCHAR" in sql_u or " NOLOCK" in sql_u or re.search(r"@\w+", sql):
        return SQLDialect.TSQL

    return SQLDialect.TSQL

class AnalyzerContext:
    def __init__(self, dialect: SQLDialect, engine=None, enable_metadata=False, enable_explain=False):
        self.dialect = dialect
        self.engine = engine
        self.enable_metadata = enable_metadata
        self.enable_explain = enable_explain

class BaseDialectAnalyzer:
    def analyze(self, sql: str, ctx: AnalyzerContext) -> dict:
        raise NotImplementedError()
