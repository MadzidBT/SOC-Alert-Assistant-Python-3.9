# Configuration (variables d'environnement) et logging.

import logging
import os
from pathlib import Path

from dotenv import load_dotenv

load_dotenv()

DEFAULT_API_URL = "https://api.anthropic.com/v1/messages"
DEFAULT_MODEL = "claude-sonnet-4-5"
LOG_FILE = "soc_alert_assistant.log"

PROJECT_ROOT = Path(__file__).resolve().parent.parent
PROMPTS_DIR = PROJECT_ROOT / "prompts"
DATA_DIR = PROJECT_ROOT / "data"


def get_api_key() -> str:
    key = os.getenv("LLM_API_KEY")
    if not key:
        raise EnvironmentError(
            "LLM_API_KEY manquant. Copiez .env.example en .env et renseignez votre clé API."
        )
    return key


def get_model() -> str:
    return os.getenv("LLM_MODEL", DEFAULT_MODEL)


def get_api_url() -> str:
    return os.getenv("LLM_API_URL", DEFAULT_API_URL)


def configurer_logging() -> logging.Logger:
    logger = logging.getLogger("soc_alert_assistant")
    if logger.handlers:
        return logger
    logger.setLevel(logging.INFO)
    fmt = logging.Formatter("%(asctime)s [%(levelname)s] %(name)s: %(message)s")
    for handler in (logging.FileHandler(LOG_FILE, encoding="utf-8"), logging.StreamHandler()):
        handler.setFormatter(fmt)
        logger.addHandler(handler)
    return logger
