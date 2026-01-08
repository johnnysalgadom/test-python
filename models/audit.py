from sqlalchemy import Column, BigInteger, Integer, String, Text, Enum, DateTime, Float, ForeignKey
from db.database import Base
from datetime import datetime, timezone
from models.models import Base
from sqlalchemy import Column, Integer, String, Boolean, ForeignKey, DateTime


class AuditCodeAnalysis(Base):
    __tablename__ = "audit_code_analysis"

    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, index=True, nullable=False)
    client_id = Column(String(64), index=True, nullable=True)

    filename = Column(String(255), nullable=False)

    language = Column(String(20), nullable=False)  # python / php / csharp / java
    file_size_kb = Column(Float, default=0)

    severity_counts = Column(String(255), nullable=True)
    total_findings = Column(Integer, default=0)
    score = Column(Float, default=0)

    ip_address = Column(String(64), nullable=True)
    created_at = Column(DateTime, default=datetime.now)


# ---------------------------------------------------------
# Tabla: AuditSQLAnalysis (log & audit)
# ---------------------------------------------------------
class AuditSQLAnalysis(Base):
    __tablename__ = "audit_sql_analysis"

    id = Column(BigInteger, primary_key=True, autoincrement=True)

    user_id = Column(Integer, ForeignKey("users.id"), nullable=False)
    client_id = Column(Integer, ForeignKey("clients.id"), nullable=True)

    filename = Column(String(255), nullable=False)
    dialect = Column(String(50), nullable=False)

    file_size_kb = Column(Integer, nullable=False, default=0)
    total_findings = Column(Integer, nullable=False, default=0)

    score = Column(Integer, nullable=False, default=0)
    exec_time_ms = Column(Integer, nullable=False, default=0)

    ip_address = Column(String(50), nullable=True)

    created_at = Column(DateTime, default=datetime.now, nullable=False)


class AuditFinding(Base):
    __tablename__ = "audit_findings"

    id = Column(Integer, primary_key=True, index=True)

    # Relación con auditoría
    audit_type = Column(
        Enum("sql", "code", name="audit_type_enum"),
        nullable=False,
        index=True,
    )

    audit_id = Column(Integer, nullable=False, index=True)

    # Usuario / cliente
    user_id = Column(Integer, ForeignKey("users.id"), nullable=False, index=True)
    client_id = Column(Integer, nullable=True, index=True)

    # Finding info
    rule_id = Column(String(100), nullable=True)
    category = Column(String(50), nullable=False)      # security / performance / clean_code
    severity = Column(String(20), nullable=False)      # low / medium / high / critical
    owasp = Column(String(100), nullable=True)

    description = Column(Text, nullable=False)
    recommendation = Column(Text, nullable=True)

    # Ubicación
    line_number = Column(Integer, nullable=True)
    object_name = Column(String(255), nullable=True)   # function / class / method
    tags = Column(String(255), nullable=True)   # function / class / method

    created_at = Column(DateTime, default=datetime.now, nullable=False)


class AuditFindingNLP(Base):
    __tablename__ = "audit_finding_nlp"

    id = Column(Integer, primary_key=True)
    finding_id = Column(Integer, ForeignKey("audit_findings.id"), nullable=False)

    user_id = Column(Integer, nullable=False)
    client_id = Column(Integer, nullable=False)

    explanation = Column(Text, nullable=False)

    confidence = Column(Float, default=0.85)
    model = Column(String(50), default="gpt-4o-mini")

    created_at = Column(DateTime, default=datetime.now())


class AuditRuleExecution(Base):
    __tablename__ = "audit_rule_execution"

    id = Column(Integer, primary_key=True)
    audit_type = Column(String(20))        # sql | code
    audit_id = Column(Integer)              # audit_sql_analysis.id OR audit_code_analysis.id

    rule_id = Column(Integer, ForeignKey("rules.id"))
    user_id = Column(Integer)
    client_id = Column(Integer)

    passed = Column(Boolean, nullable=False)
    finding_id = Column(Integer, nullable=True)

    created_at = Column(DateTime, default=lambda: datetime.now(timezone.utc))
