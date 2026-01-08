from core.constants import PATH_EMAIL_TOKEN, API_PERMISSION_DASHBOARD, AUDIT_TYPE_CODE, AUDIT_TYPE_SQL
from core.dependencies import get_current_user, get_db
from datetime import timedelta, datetime, timezone
from fastapi import APIRouter, Depends, HTTPException, Query
from models.audit import AuditSQLAnalysis, AuditCodeAnalysis, AuditFinding
from models.models import Plan, User
from schemas.metrics_schemas import PerformanceMonth, SQLDialectMetric, UsageVsPlan, MetricsResponse
from security.dependencies import require_permission
from sqlalchemy.orm import Session, joinedload
from sqlalchemy import func, text
from typing import List


router = APIRouter(prefix="/metrics", tags=["Metrics"])

@router.get("/dashboard", response_model=MetricsResponse,
    dependencies=[Depends(require_permission(API_PERMISSION_DASHBOARD))])
def get_dashboard_metrics(
    db: Session = Depends(get_db),
    current_user=Depends(get_current_user)
):
    """
    Dashboard - metrics
    """

    # 1) Performance mensual
    perf = get_performance_month(db, current_user)

    # 2) Validaciones por dialecto
    sql_dialects = get_sql_by_dialect(db, current_user)

    # 3) Uso vs plan
    usage = get_usage_vs_plan(db, current_user)

    return MetricsResponse(
        performance_month=perf,
        sql_by_dialect=sql_dialects,
        usage_vs_plan=usage
    )


@router.get("/performance/month", response_model=List[PerformanceMonth],
    dependencies=[Depends(require_permission(API_PERMISSION_DASHBOARD))])
def get_performance_month(
    db: Session = Depends(get_db),
    current_user=Depends(get_current_user)
):
    """
    Monthly performance report
    """
    one_year_ago = datetime.now() - timedelta(days=365)
    user = db.query(User).filter(User.email == current_user[PATH_EMAIL_TOKEN]).first()
    month_sql = func.date_format(AuditSQLAnalysis.created_at, "%Y-%m")

    rows = (
        db.query(
            month_sql.label("month"),
            func.avg(AuditSQLAnalysis.score).label("avg_score"),
            func.count(AuditSQLAnalysis.id).label("total_validations")
        )
        .filter(AuditSQLAnalysis.user_id == user.id)
        .filter(AuditSQLAnalysis.created_at >= one_year_ago)
        .group_by(month_sql)
        .order_by(month_sql)
        .all()
    )

    return [
        PerformanceMonth(
            month=r.month,
            avg_score=float(r.avg_score or 0),
            total_validations=r.total_validations
        )
        for r in rows
    ]


@router.get("/sql-by-dialect", response_model=List[SQLDialectMetric],
    dependencies=[Depends(require_permission(API_PERMISSION_DASHBOARD))])
def get_sql_by_dialect(
    db: Session = Depends(get_db),
    current_user=Depends(get_current_user)
):
    """
    Metrics: Sql by dialect
    """
    user = db.query(User).filter(User.email == current_user[PATH_EMAIL_TOKEN]).first()
    rows = (
        db.query(
            AuditSQLAnalysis.dialect,
            func.count(AuditSQLAnalysis.id)
        )
        .filter(AuditSQLAnalysis.user_id == user.id)
        .group_by(AuditSQLAnalysis.dialect)
        .all()
    )

    return [
        SQLDialectMetric(dialect=row[0], count=row[1])
        for row in rows
    ]


@router.get("/usage-vs-plan", response_model=UsageVsPlan,
    dependencies=[Depends(require_permission(API_PERMISSION_DASHBOARD))])
def get_usage_vs_plan(
    db: Session = Depends(get_db),
    current_user=Depends(get_current_user)
):
    """
    Metrics: Usage vs plan
    """
    today_start = datetime.now(timezone.utc).replace(hour=0, minute=0, second=0, microsecond=0)

    # 1) Obtener usuario y su plan
    user = db.query(User).filter(User.email == current_user[PATH_EMAIL_TOKEN]).first()
    if not user:
        raise HTTPException(404, "User not found")

    plan = db.query(Plan).filter(Plan.plan == user.plan).first()
    if not plan:
        raise HTTPException(500, "User plan not found")

    # 2) Contar SQL logs del día (CORRECTO)
    sql_used = (
        db.query(func.count(AuditSQLAnalysis.id))
        .filter(AuditSQLAnalysis.user_id == user.id)
        .filter(AuditSQLAnalysis.created_at >= today_start)
        .scalar() or 0
    )

    # 3) Contar logs de código, si luego agregas ese log
    code_used = 0

    sql_limit = plan.sql_daily_limit or 0
    code_limit = plan.code_daily_limit or 0

    return UsageVsPlan(
        sql_used=sql_used,
        sql_limit=sql_limit,
        code_used=code_used,
        code_limit=code_limit,
        percent_sql=(sql_used / sql_limit * 100) if sql_limit > 0 else 0,
        percent_code=(code_used / code_limit * 100) if code_limit > 0 else 0
    )


@router.get("/code-validation",
    dependencies=[Depends(require_permission(API_PERMISSION_DASHBOARD))])
def code_validation_metrics(
    db: Session = Depends(get_db),
    current_user: dict = Depends(get_current_user)
):
    """
    Returns:
      - monthly_scores: [{month: '2025-01', avg_score: 82}, ...]
      - languages: [{language:'python', count:12}, ...]
    """

    user = db.query(User).filter(
        User.email == current_user[PATH_EMAIL_TOKEN]
    ).first()

    if not user:
        raise HTTPException(401, "User not found")

    # --------------------------
    # Monthly score average
    # --------------------------
    monthly = db.execute(text("""
        SELECT 
            DATE_FORMAT(created_at, '%Y-%m') AS month,
            AVG(score) AS avg_score
        FROM audit_code_analysis
        WHERE user_id = :u
        GROUP BY 1
        ORDER BY 1
    """), {"u": user.id}).mappings().all()

    monthly_scores = [
        {"month": m["month"], "avg_score": float(m["avg_score"])}
        for m in monthly
    ]


    # --------------------------
    # Count by programming language
    # --------------------------
    langs = db.execute(text("""
        SELECT language, COUNT(*) AS total
        FROM audit_code_analysis
        WHERE user_id = :u
        GROUP BY language
    """), {"u": user.id}).mappings().all()

    languages = [
        {"language": l["language"], "count": l["total"]}
        for l in langs
    ]

    return {
        "monthly_scores": monthly_scores,
        "languages": languages
    }


@router.get("/code-today",
    dependencies=[Depends(require_permission(API_PERMISSION_DASHBOARD))])
def code_today(
    db: Session = Depends(get_db),
    current_user: dict = Depends(get_current_user)
):
    user = db.query(User).filter(
        User.email == current_user[PATH_EMAIL_TOKEN]
    ).first()

    if not user:
        raise HTTPException(401, "User not found")

    plan = db.query(Plan).filter(Plan.plan == user.plan).first()

    today = datetime.now(timezone.utc).replace(hour=0, minute=0, second=0, microsecond=0)

    used = db.query(func.count(AuditCodeAnalysis.id))\
        .filter(AuditCodeAnalysis.user_id == user.id)\
        .filter(AuditCodeAnalysis.created_at >= today)\
        .scalar()

    limit_value = plan.code_daily_limit
    percent = (used / limit_value * 100) if limit_value > 0 else 0

    return {
        "code_used": used,
        "code_limit": limit_value,
        "percent_used": percent
    }


@router.get("/audit-code-analysis",
    dependencies=[Depends(require_permission(API_PERMISSION_DASHBOARD))])
def list_audit_code_analysis(
    db: Session = Depends(get_db),
    current_user: dict = Depends(get_current_user),
    id_hash: str = Query(None, description="Encrypted user identifier"),
    language: str = Query(None, description="Filter by language"),
    from_date: str = Query(None, description="Start date YYYY-MM-DD"),
    to_date: str = Query(None, description="End date YYYY-MM-DD"),
    page: int = Query(1, ge=1),
    page_size: int = Query(20, ge=1, le=200)
):

    # ----------------------------------------------------------
    # Resolve user_id from id_hash
    # ----------------------------------------------------------
    user_id = None
    if id_hash:
        user = db.query(User).filter(User.id_hash == id_hash).first()
        if not user:
            raise HTTPException(404, "User not found for given id_hash")
        user_id = user.id

    # ----------------------------------------------------------
    # Base query WITH USER JOIN
    # ----------------------------------------------------------
    query = (
        db.query(AuditCodeAnalysis, User)
        .join(User, User.id == AuditCodeAnalysis.user_id)
    )

    # ---------------------------
    # DATE FILTERS
    # ---------------------------
    if from_date:
        dt_from = datetime.strptime(from_date, "%Y-%m-%d")
        query = query.filter(AuditCodeAnalysis.created_at >= dt_from)

    if to_date:
        dt_to = datetime.strptime(to_date, "%Y-%m-%d").replace(
            hour=23, minute=59, second=59
        )
        query = query.filter(AuditCodeAnalysis.created_at <= dt_to)

    # ---------------------------
    # USER FILTER
    # ---------------------------
    if user_id:
        query = query.filter(AuditCodeAnalysis.user_id == user_id)

    # ---------------------------
    # LANGUAGE FILTER
    # ---------------------------
    if language:
        query = query.filter(AuditCodeAnalysis.language.ilike(language))

    # ---------------------------
    # PAGINATION
    # ---------------------------
    total = query.count()
    offset = (page - 1) * page_size

    rows = (
        query
        .order_by(AuditCodeAnalysis.created_at.desc())
        .offset(offset)
        .limit(page_size)
        .all()
    )

    return {
        "page": page,
        "page_size": page_size,
        "total": total,
        "items": [
            {
                "id": audit.id,
                "filename": audit.filename,
                "language": audit.language,
                "score": audit.score,
                "ip_address": audit.ip_address,
                "created_at": audit.created_at.isoformat(),

                # 🔥 NUEVO
                "user_name": user.name,
                "user_email": user.email,
            }
            for audit, user in rows
        ],
    }


@router.get("/audit-sql-analysis",
    dependencies=[Depends(require_permission(API_PERMISSION_DASHBOARD))])
def list_audit_sql_analysis(
    db: Session = Depends(get_db),
    current_user: dict = Depends(get_current_user),
    id_hash: str = Query(None, description="Encrypted user identifier"),
    dialect: str = Query(None, description="SQL dialect"),
    from_date: str = Query(None, description="Start date YYYY-MM-DD"),
    to_date: str = Query(None, description="End date YYYY-MM-DD"),
    page: int = Query(1, ge=1),
    page_size: int = Query(20, ge=1, le=200)
):

    # ----------------------------------------------------------
    # Resolve user_id from id_hash
    # ----------------------------------------------------------
    user_id = None
    if id_hash:
        user = db.query(User).filter(User.id_hash == id_hash).first()
        if not user:
            raise HTTPException(404, "User not found for given id_hash")
        user_id = user.id

    # ----------------------------------------------------------
    # Base query WITH USER JOIN
    # ----------------------------------------------------------
    query = (
        db.query(AuditSQLAnalysis, User)
        .join(User, User.id == AuditSQLAnalysis.user_id)
    )

    # ---------------------------
    # DATE FILTERS
    # ---------------------------
    if from_date:
        dt_from = datetime.strptime(from_date, "%Y-%m-%d")
        query = query.filter(AuditSQLAnalysis.created_at >= dt_from)

    if to_date:
        dt_to = datetime.strptime(to_date, "%Y-%m-%d").replace(
            hour=23, minute=59, second=59
        )
        query = query.filter(AuditSQLAnalysis.created_at <= dt_to)

    # ---------------------------
    # USER FILTER
    # ---------------------------
    if user_id:
        query = query.filter(AuditSQLAnalysis.user_id == user_id)

    # ---------------------------
    # DIALECT FILTER
    # ---------------------------
    if dialect:
        query = query.filter(AuditSQLAnalysis.dialect.ilike(dialect))

    # ---------------------------
    # PAGINATION
    # ---------------------------
    total = query.count()
    offset = (page - 1) * page_size

    rows = (
        query
        .order_by(AuditSQLAnalysis.created_at.desc())
        .offset(offset)
        .limit(page_size)
        .all()
    )

    return {
        "page": page,
        "page_size": page_size,
        "total": total,
        "items": [
            {
                "id": audit.id,
                "filename": audit.filename,
                "dialect": audit.dialect,
                "file_size_kb": audit.file_size_kb,
                "total_findings": audit.total_findings,
                "score": audit.score,
                "exec_time_ms": audit.exec_time_ms,
                "ip_address": audit.ip_address,
                "created_at": audit.created_at.isoformat(),

                # 🔥 NUEVO
                "user_name": user.name,
                "user_email": user.email,
            }
            for audit, user in rows
        ],
    }


@router.get("/audit-code-analysis/{audit_id}/findings")
def get_code_audit_findings(
    audit_id: int,
    db: Session = Depends(get_db),
    current_user: dict = Depends(get_current_user),
):
    """
    Return findings for a specific Code Audit
    """

    # 1️⃣ Validate audit exists
    audit = (
        db.query(AuditCodeAnalysis)
        .filter(AuditCodeAnalysis.id == audit_id)
        .first()
    )

    if not audit:
        raise HTTPException(status_code=404, detail="Audit not found")

    # 2️⃣ Load findings
    findings = (
        db.query(AuditFinding)
        .filter(AuditFinding.audit_type == AUDIT_TYPE_CODE)
        .filter(AuditFinding.audit_id == audit_id)
        .order_by(AuditFinding.id)
        .all()
    )

    # 3️⃣ Serialize (NO schema needed, keep it simple)
    result = []
    for f in findings:
        result.append({
            "id": f.id,
            "rule_id": f.rule_id,
            "category": f.category,
            "severity": f.severity,
            "description": f.description,
            "recommendation": f.recommendation,
            "owasp": f.owasp,
            "line": f.line_number,
            "location": f.object_name,  # si es JSON/Text ya funciona
        })

    return result


@router.get("/audit-sql-analysis/{audit_id}/findings")
def get_sql_audit_findings(
    audit_id: int,
    db: Session = Depends(get_db),
    current_user: dict = Depends(get_current_user),
):
    """
    Return findings for a specific SQL Audit
    """

    # 1️⃣ Validate audit exists
    audit = (
        db.query(AuditSQLAnalysis)
        .filter(AuditSQLAnalysis.id == audit_id)
        .first()
    )

    if not audit:
        raise HTTPException(status_code=404, detail="Audit not found")

    # 2️⃣ Load findings
    findings = (
        db.query(AuditFinding)
        .filter(AuditFinding.audit_type == AUDIT_TYPE_SQL)
        .filter(AuditFinding.audit_id == audit_id)
        .order_by(AuditFinding.id)
        .all()
    )

    # 3️⃣ Serialize
    result = []
    for f in findings:
        result.append({
            "id": f.id,
            "rule_id": f.rule_id,
            "category": f.category,
            "severity": f.severity,
            "description": f.description,
            "recommendation": f.recommendation,
            "line": f.line_number,
        })

    return result
