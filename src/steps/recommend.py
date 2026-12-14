import json

from src.steps.base import executer_etape


def generer_recommandations(alerte: dict, mitre: dict) -> dict:
    res = executer_etape(
        "recommend",
        f"Alert data:\n{json.dumps(alerte, indent=2, ensure_ascii=False)}\n\n"
        f"MITRE mapping already identified:\n{json.dumps(mitre, indent=2, ensure_ascii=False)}",
    )
    return res if res is not None else {"investigation_steps": [], "recommendations": []}
