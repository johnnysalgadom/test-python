from datetime import datetime, timezone
from models import models


def save_report(db, creation_user: str, user_id: int, filename: str, language: str, findings):
    """
    Guarda un reporte de análisis en la base de datos
    """
    report = models.ValidationReport(
        user_id= user_id,
        filename= filename,
        language= language,
        findings_count= len(findings),
        findings= findings,
        created_at= datetime.now(timezone.utc),
        creation_user= creation_user
    )
    db.add(report)
    db.commit()
    db.refresh(report)
    return report
