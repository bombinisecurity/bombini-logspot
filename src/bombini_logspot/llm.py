import contextlib
import os

from dotenv import load_dotenv
from langchain_openai import ChatOpenAI

DEFAULT_REQUEST_TIMEOUT = 120.0


def request_timeout() -> float:
    """Return the per-request timeout in seconds from REQUEST_TIMEOUT."""

    try:
        value = float(os.environ.get("REQUEST_TIMEOUT", DEFAULT_REQUEST_TIMEOUT))
    except ValueError:
        return DEFAULT_REQUEST_TIMEOUT

    return value if value > 0 else DEFAULT_REQUEST_TIMEOUT


def create_llm(model: str | None = None) -> ChatOpenAI:
    # .env may be unreadable in a sandboxed environment.
    with contextlib.suppress(OSError):
        load_dotenv()

    api_key = os.environ.get("API_KEY") or os.environ.get("OPENAI_API_KEY")
    model = model or os.environ.get("MODEL") or os.environ.get("OPENAI_MODEL")
    base_url = os.environ.get("BASE_URL") or os.environ.get("OPENAI_BASE_URL")

    if not api_key:
        raise RuntimeError("API_KEY or OPENAI_API_KEY is not set")

    if not model:
        raise RuntimeError("MODEL or OPENAI_MODEL is not set")

    # Retries are handled by Investigator, which traces them and backs off.
    # Client-side retries would silently multiply every timeout.
    return ChatOpenAI(
        model=model,
        api_key=api_key,
        base_url=base_url or None,
        temperature=0,
        timeout=request_timeout(),
        max_retries=0,
    )
