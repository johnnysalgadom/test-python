from openai import OpenAI
from core.config import get_settings

settings = get_settings()
client = OpenAI(api_key=settings.OPENAI_API_KEY)

def ask_ai(prompt: str) -> str:
    """
    Query OpenAI using modern API (openai>=1.0.0)
    """
    try:
        completion = client.chat.completions.create(
            model="gpt-4o-mini",
            messages=[
                {"role": "system", "content": "You are an expert AI assistant for SQL QA & secure code."},
                {"role": "user", "content": prompt},
            ],
            max_tokens=500
        )

        return completion.choices[0].message.content

    except Exception as e:
        print("AI error:", e)
        return "We could not process your request right now."
