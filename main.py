#!/usr/bin/env python3
"""SOC Alert Assistant — CLI.

Usage :
    python main.py <alerte.json>              # analyse une alerte
    python main.py --batch <alertes.json>       # triage d'un lot d'alertes

Produit une analyse pour validation humaine. Aucune action automatique.
"""

import json
import sys

from src.config import configurer_logging
from src.pipeline import analyser_alerte, trier_alertes


def main() -> int:
    configurer_logging()
    if len(sys.argv) < 2:
        print(__doc__)
        return 1

    if sys.argv[1] == "--batch":
        if len(sys.argv) < 3:
            print("Usage : python main.py --batch <alertes.json>")
            return 1
        with open(sys.argv[2], "r", encoding="utf-8") as f:
            print(json.dumps(trier_alertes(json.load(f)), indent=2, ensure_ascii=False))
        return 0

    with open(sys.argv[1], "r", encoding="utf-8") as f:
        analyse = analyser_alerte(json.load(f))
    if analyse is None:
        print("Échec de l'analyse — voir soc_alert_assistant.log.")
        return 1
    print(analyse.model_dump_json(indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
