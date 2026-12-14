import json
from typing import Optional

from src.steps.base import executer_etape


def classifier_alerte(alerte: dict) -> Optional[dict]:
    return executer_etape("classify", f"Alert data:\n{json.dumps(alerte, indent=2, ensure_ascii=False)}")
