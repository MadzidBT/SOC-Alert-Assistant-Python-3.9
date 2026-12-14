import json

from src.steps.base import executer_etape


def trier_lot_alertes(alertes: list[dict]) -> dict:
    # Raisonne sur un lot entier pour détecter les corrélations (même IP/user).
    res = executer_etape(
        "triage",
        f"Alert batch ({len(alertes)} alerts):\n{json.dumps(alertes, indent=2, ensure_ascii=False)}",
    )
    return res if res is not None else {"triage_order": []}
