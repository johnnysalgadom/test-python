from core.constants import PATH_EMAIL_TOKEN, API_PERMISSION_DASHBOARD
from core.dependencies import get_current_user, get_db
from datetime import datetime, timezone
from fastapi import APIRouter, Depends, HTTPException
from gnews import GNews
from models.models import User
from models.audit import AuditFinding, AuditCodeAnalysis, AuditSQLAnalysis
import random
import re
import requests
from schemas.news_schemas import NewsItem
from security.dependencies import require_permission
from sqlalchemy import desc
from sqlalchemy.orm import Session, aliased
from urllib.parse import quote_plus
from typing import List


router = APIRouter(prefix="/news", tags=["News"])

GENERIC_QUERIES = [
        "quality assurance", 
        "software testing", 
        "secure code", 
        "cybersecurity", 
        "devops automation", 
        "secure coding practices", 
        "software quality", 
        "code security"
    ]

@router.get("", response_model=List[NewsItem],
    dependencies=[Depends(require_permission(API_PERMISSION_DASHBOARD))])
def get_news(current_user: dict = Depends(get_current_user)):
    """
    Get news from  Google News / gnews,
    filter by generics topics: TI/QA/Security.
    """
    lang = "en"
    max_results = 3
    queries = GENERIC_QUERIES
    try:
        return get_news_from_google(queries=queries, language=lang, max_results=max_results)
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Error fetching news: {e}")


def get_news_from_google (queries: str = "", language: str = "en", max_results:int = 5):

    gn = GNews(language=language, max_results=max_results)
    items = []
    seen_urls = set()
    for query in queries:
        articles = gn.get_news(query)
        for art in articles:
            url = art.get("url")
            if url in seen_urls:
                continue
            seen_urls.add(url)
            items.append(NewsItem(
                title = art.get("title"),
                summary = art.get("desc") or art.get("description"),
                url = url,
                published_at = art.get("published date"),
                source = art.get("publisher").get("title") if art.get("publisher").get("title") else None, 
            ))
            break

    return random.sample(items, k=max_results)


STOPWORDS = {
    "use", "using", "detected", "possible", "may", "allow", "where",
    "without", "data", "user", "input", "code", "query", "between"
}

def extract_topics_from_findings(findings, max_topics=3):
    keywords = set()

    for f in findings:
        if not f.description:
            continue

        if f.dialect:
            keywords.add(f"{f.description} {f.dialect}")
        elif f.language:
            keywords.add(f"{f.description} {f.language}")
        else:
            keywords.add(f.description)

    keywords = list(keywords)

    return random.sample(keywords, k=max_topics)


def fetch_from_devto(topic, limit=2):
    url = "https://dev.to/api/articles"
    params = {
        "tag": topic.replace(" ", "-"),
        "per_page": limit
    }

    r = requests.get(url, params=params, timeout=5)
    if r.status_code != 200:
        return []

    return [
        {
            "title": a["title"],
            "summary": a.get("description", ""),
            "url": a["url"],
            "published_at": a.get("published_at"),
            "source": "Dev.to"
        }
        for a in r.json()
    ]


def fetch_from_hackernews(topic, limit=2):
    url = "https://hn.algolia.com/api/v1/search_by_date"
    params = {
        "query": topic,
        "tags": "story",
        "hitsPerPage": limit
    }

    r = requests.get(url, params=params, timeout=5)
    if r.status_code != 200:
        return []

    return [
        {
            "title": h["title"],
            "summary": h.get("story_text") or "",
            "url": h.get("url") or "",
            "published_at": h.get("created_at"),
            "source": "Hacker News"
        }
        for h in r.json().get("hits", [])
        if h.get("title") and h.get("url")
    ]


def fetch_from_google(topic, limit=2):
    q = quote_plus(topic)
    url = f"https://www.google.com/search?q={q}+best+practices+security"

    return [
        {
            "title": f"Search results for {topic}",
            "summary": "Google search fallback result",
            "url": url,
            "published_at": datetime.now(timezone.utc).isoformat(),
            "source": "Google Search"
        }
    ]


@router.get("/recommended",
    dependencies=[Depends(require_permission(API_PERMISSION_DASHBOARD))])
def get_recommended_news(
    db: Session = Depends(get_db),
    current_user: dict = Depends(get_current_user),
):
    """
        Get news / articles about audit findings by user
    """
    # 1️⃣ Resolver usuario
    user = (
        db.query(User)
        .filter(User.email == current_user[PATH_EMAIL_TOKEN])
        .first()
    )

    if not user:
        raise HTTPException(status_code=401, detail="User not found")

    SQL = aliased(AuditSQLAnalysis)
    CODE = aliased(AuditCodeAnalysis)

    # 2️⃣ Obtener últimos 10 findings
    findings = (
        db.query(
            AuditFinding.description,
            SQL.dialect.label("dialect"),
            CODE.language.label("language")
        )
        .outerjoin(
            SQL,
            (AuditFinding.audit_type == "sql") &
            (AuditFinding.audit_id == SQL.id)
        )
        .outerjoin(
            CODE,
            (AuditFinding.audit_type == "code") &
            (AuditFinding.audit_id == CODE.id)
        )
        .filter(AuditFinding.user_id == user.id)
        .order_by(desc(AuditFinding.created_at))
        .limit(20)
        .all()
    )


    if not findings:
        lang = "en"
        max_results = 3
        queries = GENERIC_QUERIES
        try:
            return get_news_from_google(queries=queries, language=lang, max_results=max_results)
        except Exception as e:
            raise HTTPException(status_code=500, detail=f"Error fetching news: {e}")

    # 3️⃣ Extraer 3 tópicos aleatorios
    topics = extract_topics_from_findings(findings, max_topics=3)
    articles = []

    # 4️⃣ Buscar artículos
    for topic in topics:
        results = fetch_from_devto(topic)

        if not results:
            results = fetch_from_hackernews(topic)

        if not results:
            results = fetch_from_google(topic)

        articles.extend(results)

    # 5️⃣ Normalizar y limitar
    articles = articles[:4]

    return articles


