# Client API LLM robuste : timeout, retry avec backoff exponentiel, gestion différenciée des erreurs. 
# Écrit pour l'API Anthropic (/v1/messages) ; pour un autre fournisseur, seule cette fonction est à adapter.

import logging
import time
from typing import Optional

import requests

from src.config import get_api_key, get_api_url, get_model

logger = logging.getLogger("soc_alert_assistant")

MAX_TOKENS = 1200
TIMEOUT_SECONDES = 30


def appeler_llm(prompt_utilisateur: str, prompt_systeme: str, max_tentatives: int = 3) -> Optional[str]:
    # Retourne le texte généré, ou None en cas d'échec définitif.
    headers = {
        "x-api-key": get_api_key(),
        "anthropic-version": "2023-06-01",
        "Content-Type": "application/json",
    }
    payload = {
        "model": get_model(),
        "max_tokens": MAX_TOKENS,
        "system": prompt_systeme,
        "messages": [{"role": "user", "content": prompt_utilisateur}],
    }
    delai = 1
    for tentative in range(1, max_tentatives + 1):
        try:
            r = requests.post(get_api_url(), headers=headers, json=payload, timeout=TIMEOUT_SECONDES)
            r.raise_for_status()
            return r.json()["content"][0]["text"]
        except requests.exceptions.HTTPError as e:
            code = e.response.status_code if e.response is not None else None
            if code == 429 or (code is not None and code >= 500):
                logger.warning(f"Erreur {code} (tentative {tentative}/{max_tentatives}), attente {delai}s")
                time.sleep(delai)
                delai *= 2
            else:
                logger.error(f"Erreur HTTP non récupérable ({code})")
                return None
        except requests.exceptions.Timeout:
            logger.warning(f"Timeout (tentative {tentative}/{max_tentatives})")
            time.sleep(delai)
            delai *= 2
        except requests.exceptions.RequestException as e:
            logger.error(f"Erreur réseau : {e}")
            time.sleep(delai)
            delai *= 2
    logger.error("Échec de l'appel LLM après toutes les tentatives")
    return None
