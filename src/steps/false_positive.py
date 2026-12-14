import json
from typing import Optional

from src.config import DATA_DIR
from src.steps.base import executer_etape


def evaluer_faux_positif(alerte: dict) -> Optional[dict]:
    contexte = json.loads((DATA_DIR / "false_positive_context.json").read_text(encoding="utf-8"))
    return executer_etape(
        "false_positive",
        f"Known context:\n{json.dumps(contexte, indent=2, ensure_ascii=False)}\n\n"
        f"Alert data:\n{json.dumps(alerte, indent=2, ensure_ascii=False)}",
    )
