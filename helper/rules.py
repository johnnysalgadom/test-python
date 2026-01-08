from models.models import Rule

def load_rules(db, validation_type: str, language: str | None):
    q = db.query(Rule).filter(
        Rule.validation_type == validation_type,
        Rule.enabled == True
    )

    if language:
        q = q.filter(
            (Rule.language == language) | (Rule.language.is_(None))
        )

    return q.all()
