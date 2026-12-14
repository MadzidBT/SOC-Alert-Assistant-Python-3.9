# Chargement d'un prompt depuis prompts/, appel LLM, parsing JSON.

import json
import logging
from typing import Optional

from src.config import PROMPTS_DIR
from src.llm_client import appeler_llm
from src.validator import nettoyer_reponse_json

logger = logging.getLogger("soc_alert_assistant")
_CACHE: dict[str, str] = {}


def charger_prompt(nom: str) -> str:
    if nom not in _CACHE:
        _CACHE[nom] = (PROMPTS_DIR / f"{nom}.txt").read_text(encoding="utf-8")
    return _CACHE[nom]


def executer_etape(nom_prompt: str, prompt_utilisateur: str) -> Optional[dict]:
    # Retourne un dict parsé, ou None en cas d'échec (jamais d'exception).
    reponse = appeler_llm(prompt_utilisateur, charger_prompt(nom_prompt))
    if reponse is None:
        logger.error(f"Étape '{nom_prompt}' : aucune réponse du LLM")
        return None
    try:
        data = json.loads(nettoyer_reponse_json(reponse))
    except json.JSONDecodeError:
        logger.error(f"Étape '{nom_prompt}' : réponse JSON invalide")
        return None
    if not isinstance(data, dict):
        logger.error(f"Étape '{nom_prompt}' : JSON inattendu (objet attendu)")
        return None
    return data
