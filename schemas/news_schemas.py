from pydantic import BaseModel
from typing import Optional


class NewsItem(BaseModel):
    title: str
    summary: Optional[str] = None
    url: str
    published_at: Optional[str] = None
    source: Optional[str] = None
