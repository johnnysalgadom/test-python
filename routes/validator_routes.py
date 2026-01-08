import chardet
from core.constants import (
    PATH_EMAIL_TOKEN,
    DIALECT_AUTO,
    DIALECT_TSQL,
    DIALECT_MYSQL,
    DIALECT_POSTGRES,
    DIALECT_ORACLE,
    AUDIT_TYPE_SQL,
    AUDIT_TYPE_CODE,
    API_PERMISSION_SQL_VALIDATION,
    API_PERMISSION_CODE_VALIDATION,
    RULE_VALIDATION_CODE,
    RULE_VALIDATION_SQL 
)
from core.dependencies import get_db, get_current_user
from core.logging_config import logger
from core.rate_limiter import rate_limiter
from dataclasses import dataclass
from datetime import datetime, timezone
from fastapi import APIRouter, UploadFile, File, HTTPException, Depends, Query, Request
from fastapi.responses import JSONResponse
from models.models import User, Plan, Rule
from models.audit import AuditFinding, AuditSQLAnalysis, AuditCodeAnalysis, AuditRuleExecution
from security.dependencies import require_permission
from sqlalchemy import func, or_
from sqlalchemy.orm import Session
from validator.sql_analyzer.sql_analyzer import SQLAnalyzer
from validator.sql_analyzer.performance_analyzer import SQLPerformanceAnalyzer
from validator.sql_analyzer.analyzer_base import SQLDialect
from validator.code_analyzer.code_analyzer import CodeAnalyzer
from validator.rules.rule_engine import RuleEngine
import time
from typing import Optional


@dataclass
class RuleExecutionResult:
    rule_id: str
    name: str
    category: str
    passed: bool
    finding_id: Optional[int] = None


router = APIRouter(prefix="/validator", tags=["Validator"])


def get_client_ip(request: Request):
    x_forwarded_for = request.headers.get("X-Forwarded-For")
    if x_forwarded_for:
        return x_forwarded_for.split(",")[0].strip()

    if request.client:
        return request.client.host
    return "0.0.0.0"


# ============================================================
# SQL ANALYZE (SIN CAMBIOS)
# ============================================================
@router.post(
    "/sql-analyze",
    dependencies=[Depends(require_permission(API_PERMISSION_SQL_VALIDATION))]
)
async def analyze_sql_script(
    request: Request,
    file: UploadFile = File(...),
    dialect: str = Query("auto", description="Dialect: auto, tsql, mysql, postgres, oracle"),
    current_user: dict = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    """
    Analyzes an SQL script (.sql file) and returns findings + performance analytics.
    Adds: validated_rules (only PASSED rules from DB).
    """

    try:
        user_obj = db.query(User).filter(User.email == current_user.get(PATH_EMAIL_TOKEN)).first()

        if not user_obj:
            raise HTTPException(401, "User not found")

        # -------------------------------
        # Rate Limit
        # -------------------------------
        if not rate_limiter.allow(user_obj.id, user_obj.client_id):
            logger.warning(f"RATE_LIMIT user={user_obj.id} client={user_obj.client_id}")
            raise HTTPException(429, "Rate limit exceeded. Try again later.")

        start_time = time.time()

        # -------------------------------
        # Read SQL file
        # -------------------------------
        data = await file.read()
        encoding = chardet.detect(data)["encoding"] or "utf-8"
        sql_text = data.decode(encoding)

        # -------------------------------
        # SQL Standards Analyzer (findings)
        # -------------------------------
        analyzer = SQLAnalyzer(
            db,
            encoding,
            user_obj.id,
            user_obj.client_id,
            dialect=None if dialect == DIALECT_AUTO else dialect
        )
        findings = analyzer.analyze(sql_text)

        # -------------------------------
        # SQL PERFORMANCE ANALYZER
        # -------------------------------
        perf = SQLPerformanceAnalyzer()

        if dialect == DIALECT_AUTO:
            perf_result = perf.analyze_script(sql_text, auto_detect_dialect=True)
        elif dialect == DIALECT_TSQL:
            perf_result = perf.analyze_script(sql_text, dialect=SQLDialect.TSQL)
        elif dialect == DIALECT_MYSQL:
            perf_result = perf.analyze_script(sql_text, dialect=SQLDialect.MYSQL)
        elif dialect == DIALECT_POSTGRES:
            perf_result = perf.analyze_script(sql_text, dialect=SQLDialect.POSTGRES)
        elif dialect == DIALECT_ORACLE:
            perf_result = perf.analyze_script(sql_text, dialect=SQLDialect.ORACLE)
        else:
            raise HTTPException(400, f"Unknown dialect: {dialect}")

        # -------------------------------
        # Execution time
        # -------------------------------
        exec_ms = int((time.time() - start_time) * 1000)

        # -------------------------------
        # Audit sql
        # -------------------------------
        sqlAudit = AuditSQLAnalysis(
            user_id=user_obj.id,
            client_id=user_obj.client_id,
            filename=file.filename,
            dialect=dialect,
            file_size_kb=len(data) / 1024,
            total_findings=len(findings),
            score=perf_result.get("average_score", 0),
            exec_time_ms=exec_ms,
            ip_address=get_client_ip(request),
            created_at=datetime.now(timezone.utc),
        )
        db.add(sqlAudit)
        db.flush()

        # Guardar findings en DB tal cual estabas haciendo
        for f in findings:
            finding = AuditFinding(
                audit_type=AUDIT_TYPE_SQL,
                audit_id=sqlAudit.id,
                user_id=user_obj.id,
                client_id=user_obj.client_id,
                rule_id=f.get("rule_id"),
                category="",
                severity=f["severity"],
                description=f["description"],
                recommendation=f.get("recommendation"),
                line_number=f.get("line"),
                created_at=datetime.now(timezone.utc),
            )
            db.add(finding)
            db.flush()
            f["id"] = finding.id

        # ---------------------------------------------------------
        # ✅ NUEVO: Construir validated_rules PASSED desde Rules(DB)
        # ---------------------------------------------------------

        # 1) dialecto efectivo (cuando es auto, usar perf_result["mode"])
        effective_dialect = dialect
        if dialect == DIALECT_AUTO:
            mode = (perf_result.get("mode") or "").strip().lower()
            # mode viene como: "mysql" / "postgres" / "oracle" / "tsql"
            effective_dialect = mode or None

        # 2) normalizar posibles nombres para no perder matches
        dialect_candidates = []
        if effective_dialect:
            d = effective_dialect.strip().lower()
            if d in ["t-sql", "tsql"]:
                dialect_candidates = ["tsql", "t-sql"]
            elif d in ["postgres", "postgresql"]:
                dialect_candidates = ["postgres", "postgresql"]
            else:
                dialect_candidates = [d]

        # 3) traer rules SQL activas + rules globales (language NULL o "")
        q = (
            db.query(Rule)
            .filter(Rule.validation_type == "sql")
            .filter(Rule.status == 1)
        )

        if dialect_candidates:
            q = q.filter(
                or_(
                    Rule.language.in_(dialect_candidates),
                    Rule.language.is_(None),
                    Rule.language == ""
                )
            )
        else:
            # si no sabemos dialecto, al menos retornar rules globales
            q = q.filter(or_(Rule.language.is_(None), Rule.language == ""))

        sql_rules = q.all()

        # 4) reglas que fallaron según findings
        failed_rule_codes = set()
        for f in findings:
            if isinstance(f, dict) and f.get("rule_id"):
                failed_rule_codes.add(f["rule_id"])

        # 5) Solo PASSED
        validated_rules = []
        for r in sql_rules:
            if r.rule_code not in failed_rule_codes:
                validated_rules.append({
                    "rule_code": r.rule_code,
                    "name": r.name,
                    "description": r.description,
                    "severity": r.severity,
                    "validation_type": r.validation_type,
                    "language": r.language,
                    "status": "passed",
                })

        db.commit()

        # -------------------------------
        # Logging
        # -------------------------------
        logger.info({
            "user_id": user_obj.id,
            "client_id": user_obj.client_id,
            "filename": file.filename,
            "dialect": dialect,
            "effective_dialect": effective_dialect,
            "findings": len(findings),
            "passed_rules": len(validated_rules),
            "score": perf_result.get("average_score"),
            "exec_ms": exec_ms
        })

        # -------------------------------
        # Response
        # -------------------------------
        return JSONResponse(
            status_code=200,
            content={
                "file_name": file.filename,
                "user": current_user.get(PATH_EMAIL_TOKEN),
                "total_findings": len(findings),
                "findings": findings,                  # ✅ igual que antes
                "performance_analyzer": perf_result,   # ✅ igual que antes
                "validated_rules": validated_rules,    # ✅ NUEVO: solo PASSED
            }
        )

    except Exception as e:
        logger.exception("Error processing SQL file")
        raise HTTPException(500, f"Error processing SQL file: {str(e)}")


@router.get("/check-sql-limit",
    dependencies=[Depends(require_permission(API_PERMISSION_SQL_VALIDATION))])
def check_sql_daily_limit(
    db: Session = Depends(get_db),
    current_user: dict = Depends(get_current_user)
):
    """
    Check that the user exceeded the daily limit
    """

    # 1️⃣ Buscar usuario por email del token
    user = db.query(User).filter(User.email == current_user[PATH_EMAIL_TOKEN]).first()

    if not user:
        raise HTTPException(401, "User not found.")

    # 2️⃣ Obtener datos del plan
    plan = db.query(Plan).filter(Plan.plan == user.plan).first()
    if not plan:
        raise HTTPException(500, "User plan not found.")

    sql_limit = plan.sql_daily_limit  # Límite permitido por día

    # Si el plan no tiene límite (0 = ilimitado)
    if sql_limit == 0:
        return {
            "limit_exceeded": False,
            "sql_used": 0,
            "sql_limit": 0,
            "message": "Unlimited plan"
        }

    # 3️⃣ Calcular inicio del día
    today_start = datetime.now(timezone.utc).replace(hour=0, minute=0, second=0, microsecond=0)

    # 4️⃣ Contar validaciones realizadas HOY
    sql_used = (
        db.query(func.count(AuditSQLAnalysis.id))
        .filter(AuditSQLAnalysis.user_id == user.id)
        .filter(AuditSQLAnalysis.created_at >= today_start)
        .scalar()
    )

    # 5️⃣ Validación final
    limit_exceeded = sql_used >= sql_limit

    return {
        "limit_exceeded": limit_exceeded,
        "sql_used": sql_used,
        "sql_limit": sql_limit,
        "remaining": max(sql_limit - sql_used, 0),
        "message": "Daily SQL validation limit reached" if limit_exceeded else "OK"
    }


# ============================================================
# CODE ANALYZE (CAMBIO APLICADO AQUÍ)
# ============================================================
@router.post(
    "/code-analyze",
    dependencies=[Depends(require_permission(API_PERMISSION_CODE_VALIDATION))]
)
async def analyze_code_file(
    request: Request,
    file: UploadFile = File(...),
    current_user: dict = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    try:
        # ------------------------------
        # Load user
        # ------------------------------
        user_obj = db.query(User).filter(
            User.email == current_user.get(PATH_EMAIL_TOKEN)
        ).first()

        if not user_obj:
            raise HTTPException(401, "User not found")

        if not rate_limiter.allow(user_obj.id, user_obj.client_id):
            raise HTTPException(429, "Rate limit exceeded")

        # ------------------------------
        # Read file
        # ------------------------------
        raw = await file.read()
        encoding = chardet.detect(raw)["encoding"] or "utf-8"

        try:
            code_text = raw.decode(encoding)
        except:
            raise HTTPException(400, "Unsupported encoding")

        # ------------------------------
        # Detect language (CodeAnalyzer solo detecta)
        # ------------------------------
        analyzer = CodeAnalyzer()
        meta = analyzer.analyze_file(file.filename, code_text)

        language = meta["language"]

        # ------------------------------
        # Load RULES from DB (🔥 CLAVE)
        # ------------------------------
        rules = (
            db.query(Rule)
            .filter(
                Rule.validation_type == RULE_VALIDATION_CODE ,
                Rule.status == 1,
                or_(
                    Rule.language == language,
                    Rule.language.is_(None),
                    Rule.language == ""
                )
            )
            .all()
        )

        engine = RuleEngine(rules)
        passed_rules, failed_rules = engine.execute(meta.get("findings", []))

        # ------------------------------
        # Calculate score (simple version)
        # ------------------------------
        total_rules = len(rules)
        failed_count = len(failed_rules)
        score = 100 if total_rules == 0 else int(
            ((total_rules - failed_count) / total_rules) * 100
        )

        # ------------------------------
        # Save audit
        # ------------------------------
        audit = AuditCodeAnalysis(
            user_id=user_obj.id,
            client_id=user_obj.client_id,
            filename=file.filename,
            language=language,
            severity_counts="",  # se puede mejorar luego
            total_findings=failed_count,
            score=score,
            ip_address=get_client_ip(request),
            created_at=datetime.now(timezone.utc),
        )
        db.add(audit)
        db.flush()

        findings_response = []
        validated_rules = []

        # ------------------------------
        # PASSED RULES
        # ------------------------------
        for rule in passed_rules:
            db.add(
                AuditRuleExecution(
                    audit_type=AUDIT_TYPE_CODE,
                    audit_id=audit.id,
                    rule_id=rule.id,
                    user_id=user_obj.id,
                    client_id=user_obj.client_id,
                    passed=True,
                )
            )

            validated_rules.append({
                "rule_code": rule.rule_code,
                "name": rule.name,
                "category": rule.validation_type,
                "status": "passed",
                "finding_id": None,
            })

        # ------------------------------
        # FAILED RULES → AuditFinding
        # ------------------------------
        for failed_rule in failed_rules:
            finding = AuditFinding(
                user_id = user_obj.id,
                client_id = user_obj.client_id,
                audit_type = AUDIT_TYPE_CODE,
                audit_id = audit.id,
                rule_id = failed_rule.get("rule").rule_code,
                category = failed_rule.get("rule").validation_type,
                severity = failed_rule.get("rule").severity,
                description = failed_rule.get("rule").description,
                recommendation = failed_rule.get("rule").recommendation,
                created_at = datetime.now(timezone.utc),
            )
            db.add(finding)
            db.flush()

            db.add(
                AuditRuleExecution(
                    audit_type=AUDIT_TYPE_CODE,
                    audit_id=audit.id,
                    rule_id=rule.id,
                    user_id=user_obj.id,
                    client_id=user_obj.client_id,
                    passed=False,
                    finding_id=finding.id,
                )
            )

            findings_response.append({
                "id": finding.id,
                "rule_id": failed_rule.get("rule").rule_code,
                "category": failed_rule.get("rule").validation_type,
                "severity": failed_rule.get("rule").severity,
                "description": failed_rule.get("rule").description,
                "recommendation": failed_rule.get("rule").recommendation,
                "owasp": failed_rule.get("finding").get("owasp"),
                "line": failed_rule.get("finding").get("line"),
                "location": failed_rule.get("finding").get("location")
            })

            validated_rules.append({
                "rule_code": failed_rule.get("rule").rule_code,
                "name": failed_rule.get("rule").name,
                "category": failed_rule.get("rule").validation_type,
                "status": "failed",
                "finding_id": finding.id,
            })

        db.commit()

        # ------------------------------
        # Logging
        # ------------------------------
        logger.info({
            "event": "code_analysis_rule_engine",
            "user_id": user_obj.id,
            "file": file.filename,
            "language": language,
            "rules_total": total_rules,
            "rules_failed": failed_count,
            "score": score,
        })

        # ------------------------------
        # Response
        # ------------------------------
        return {
            "user": current_user.get(PATH_EMAIL_TOKEN),
            "file_name": file.filename,
            "analysis": {
                "language": language,
                "score": score,
                "findings": findings_response,
                "summary": (
                    "No issues detected. All rules passed."
                    if failed_count == 0
                    else f"{failed_count} rule(s) failed."
                ),
            },
            "validated_rules": validated_rules,
        }

    except Exception as e:
        logger.exception("Code analysis failed")
        raise HTTPException(500, f"Error processing code file: {str(e)}")


# ============================================================
# CHECK CODE LIMIT (SIN CAMBIOS)
# ============================================================
@router.get(
    "/check-code-limit",
    dependencies=[Depends(require_permission(API_PERMISSION_CODE_VALIDATION))]
)
def check_code_daily_limit(
    db: Session = Depends(get_db),
    current_user: dict = Depends(get_current_user),
):
    user = db.query(User).filter(
        User.email == current_user[PATH_EMAIL_TOKEN]
    ).first()

    if not user:
        raise HTTPException(401, "User not found")

    plan = db.query(Plan).filter(Plan.plan == user.plan).first()
    if not plan:
        raise HTTPException(500, "Plan not found")

    code_limit = plan.code_daily_limit

    if code_limit == 0:
        return {
            "limit_exceeded": False,
            "code_used": 0,
            "code_limit": 0,
            "message": "Unlimited plan",
        }

    today_start = datetime.now(timezone.utc).replace(
        hour=0, minute=0, second=0, microsecond=0
    )

    code_used = (
        db.query(func.count(AuditCodeAnalysis.id))
        .filter(AuditCodeAnalysis.user_id == user.id)
        .filter(AuditCodeAnalysis.created_at >= today_start)
        .scalar()
    )

    limit_exceeded = code_used >= code_limit

    return {
        "limit_exceeded": limit_exceeded,
        "code_used": code_used,
        "code_limit": code_limit,
        "remaining": max(code_limit - code_used, 0),
        "message": "Daily Code validation limit reached" if limit_exceeded else "OK",
    }
