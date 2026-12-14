# Vérification anti-hallucination des IOC, validation des IDs MITRE contre la liste fermée, et pré-filtrage des techniques candidates.

import json
import logging
from typing import Optional

from src.config import DATA_DIR

logger = logging.getLogger("soc_alert_assistant")

MITRE_CANDIDATES_PATH = DATA_DIR / "mitre_candidates.json"
_MITRE_CACHE: Optional[list[dict]] = None


def nettoyer_reponse_json(texte: str) -> str:
    # Retire d'éventuelles balises Markdown (```json ... ```) avant parsing.
    texte = texte.strip()
    if texte.startswith("```"):
        parties = texte.split("```")
        if len(parties) > 1:
            texte = parties[1]
            if texte.startswith("json"):
                texte = texte[4:]
            texte = texte.strip()
    return texte


def verifier_ioc_dans_source(indicators: list[dict], texte_source: str) -> list[str]:
    # IOC cités par le LLM mais absents du texte source (hallucination).
    return [
        str(i.get("value", ""))
        for i in indicators
        if i.get("value") and str(i["value"]) not in texte_source
    ]


def charger_candidats_mitre() -> list[dict]:
    global _MITRE_CACHE
    if _MITRE_CACHE is None:
        with open(MITRE_CANDIDATES_PATH, "r", encoding="utf-8") as f:
            _MITRE_CACHE = json.load(f)
    return _MITRE_CACHE


def filtrer_candidats_par_mots_cles(mots_cles: list[str], limite: int = 10) -> list[dict]:
    # Pré-filtre la liste fermée par mot-clé ; retombe sur les premiers candidats si aucun ne correspond.
    candidats = charger_candidats_mitre()
    mots = [m.lower() for m in mots_cles if m and len(m) > 2]
    if not mots:
        return candidats[:limite]
    trouves = [
        c for c in candidats
        if any(m in c["name"].lower() or m in c.get("description", "").lower() for m in mots)
    ]
    return (trouves or candidats)[:limite]


def filtrer_mitre_hors_liste(mitre_attack: list[dict]) -> list[dict]:
    # Garde-fou côté code : supprime toute technique dont l'ID n'existe pas dans la liste fermée (le LLM ne doit jamais inventer un ID MITRE).
    ids_valides = {c["id"] for c in charger_candidats_mitre()}
    gardees = []
    for t in mitre_attack:
        if t.get("id") in ids_valides:
            gardees.append(t)
        else:
            logger.warning(f"Technique MITRE hors liste rejetée : {t.get('id')}")
    return gardees
