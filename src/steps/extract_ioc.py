import json

from src.steps.base import executer_etape


def extraire_iocs(alerte: dict) -> dict:
    res = executer_etape("extract_ioc", f"Alert data:\n{json.dumps(alerte, indent=2, ensure_ascii=False)}")
    return res if res is not None else {"iocs": []}
