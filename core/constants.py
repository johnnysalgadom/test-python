# core/constants.py

SQL_LANG = "sql"
PYTHON_LANG = "python"
JAVA_LANG = "java"
PHP_LANG = "php"
CSHARP_LANG = "csharp"
SUPPORTED_LANGUAGES = [SQL_LANG, PYTHON_LANG, JAVA_LANG, CSHARP_LANG, PHP_LANG]

SEVERITY_LEVELS = ["info", "low", "medium", "high", "critical"]

DEFAULT_PLAN = "basic"
PLAN_PLUS = "plus"
PLAN_BASIC = "basic"

SQL_KEYWORDS = {
    'SELECT', 'FROM', 'WHERE', 'JOIN', 'LEFT', 'RIGHT', 'INNER', 'OUTER',
    'ON', 'GROUP', 'BY', 'ORDER', 'INSERT', 'INTO', 'VALUES', 'UPDATE', 'SET',
    'DELETE', 'CREATE', 'TABLE', 'ALTER', 'DROP', 'BEGIN', 'END', 'COMMIT', 'ROLLBACK',
    'UNION', 'ALL', 'DISTINCT', 'CASE', 'WHEN', 'THEN', 'ELSE', 'AND', 'OR', 'NOT',
    'IN', 'IS', 'NULL', 'LIKE', 'EXISTS', 'BETWEEN', 'HAVING', 'AS', 'TOP', 'LIMIT',
    'OFFSET', 'DECLARE', 'CURSOR', 'FETCH', 'CLOSE', 'DEALLOCATE', 'OPEN', 'EXEC',
    'TRUNCATE', 'INDEX', 'VIEW', 'FUNCTION', 'PROCEDURE',
    # DCL (no soportado directamente por sqlparse)
    'GRANT', 'REVOKE', 'DENY'
    # ADD
    "CATCH", "DECODE", "MERGE", "NVL", "SYSDATE", "TO_DATE", "TRUNC", "TRY", "TRANSACTION", 'COUNT', 'ISNULL', 'GROUP BY'
}

PATH_EMAIL_TOKEN = "sub"
PATH_CLIENT_TOKEN = "client_id"
PATH_ROLE_TOKEN =  "role"

DIALECT_AUTO = "auto"
DIALECT_TSQL = "t-sql"
DIALECT_MYSQL = "mysql"
DIALECT_POSTGRES = "postgres"
DIALECT_ORACLE = "oracle"

AUDIT_TYPE_SQL = "sql"
AUDIT_TYPE_CODE = "code"

