import json

from src.steps.base import executer_etape
from src.validator import filtrer_candidats_par_mots_cles, filtrer_mitre_hors_liste


def mapper_mitre(alerte: dict, hypothese: str = "") -> dict:
    # Le LLM choisit uniquement parmi une liste fermée pré-filtrée ; toute technique hors liste est rejetée côté code.
    mots = hypothese.split() + str(alerte.get("rule_description", "")).split()
    candidats = filtrer_candidats_par_mots_cles(mots, limite=10)
    res = executer_etape(
        "mitre_mapping",
        f"Candidate techniques (choose ONLY from this list):\n"
        f"{json.dumps(candidats, indent=2, ensure_ascii=False)}\n\n"
        f"Alert data:\n{json.dumps(alerte, indent=2, ensure_ascii=False)}\n\n"
        f"Attack hypothesis: {hypothese}",
    )
    if res is None:
        return {"mitre_attack": []}
    res["mitre_attack"] = filtrer_mitre_hors_liste(res.get("mitre_attack", []))
    return res
