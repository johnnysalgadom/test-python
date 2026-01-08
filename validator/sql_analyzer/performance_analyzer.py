# performance_analyzer.py
from validator.sql_analyzer.analyzer_base import SQLDialect, detect_dialect, AnalyzerContext
from validator.sql_analyzer.analyzer_tsql import TSQLAnalyzer
from validator.sql_analyzer.analyzer_mysql import MySQLAnalyzer
from validator.sql_analyzer.analyzer_postgres import PostgresAnalyzer
from validator.sql_analyzer.analyzer_oracle import OracleAnalyzer

class SQLPerformanceAnalyzer:
    def __init__(self):
        self.analyzers = {
            SQLDialect.TSQL: TSQLAnalyzer(),
            SQLDialect.MYSQL: MySQLAnalyzer(),
            SQLDialect.POSTGRES: PostgresAnalyzer(),
            SQLDialect.ORACLE: OracleAnalyzer(),
        }

    def analyze_script(
        self, 
        sql: str, 
        dialect: SQLDialect = None, 
        engine=None, 
        enable_metadata=False, 
        enable_explain=False, 
        auto_detect_dialect=True,
    ):
        if auto_detect_dialect or dialect is None:
            dialect = detect_dialect(sql)

        ctx = AnalyzerContext(
            dialect=dialect,
            engine=engine,
            enable_metadata=enable_metadata,
            enable_explain=enable_explain,
        )

        analyzer = self.analyzers[dialect]
        return analyzer.analyze(sql, ctx)
