# Orchestration du SOC Alert Assistant : 6 étapes spécialisées, validation pydantic, vérification anti-hallucination des IOC. 
# Ne déclenche jamais d'action automatique : produit uniquement une analyse pour validation humaine.

import json
import logging
from typing import Optional

from pydantic import ValidationError

from src.schema import AlertAnalysis
from src.steps.classify import classifier_alerte
from src.steps.extract_ioc import extraire_iocs
from src.steps.false_positive import evaluer_faux_positif
from src.steps.mitre_mapping import mapper_mitre
from src.steps.recommend import generer_recommandations
from src.steps.summarize import resumer_alerte
from src.steps.triage import trier_lot_alertes
from src.validator import verifier_ioc_dans_source

logger = logging.getLogger("soc_alert_assistant")


def analyser_alerte(alerte: dict) -> Optional[AlertAnalysis]:
    logger.info(f"Pipeline démarré pour rule_id={alerte.get('rule_id', '?')}")

    resume = resumer_alerte(alerte)
    classification = classifier_alerte(alerte)
    if resume is None or classification is None:
        logger.error("Étape résumé ou classification en échec — pipeline interrompu")
        return None

    # Biais prudent : en cas d'échec, on ne suppose JAMAIS un faux positif.
    faux_positif = evaluer_faux_positif(alerte) or {"is_likely_false_positive": False, "confidence": "low"}
    iocs = extraire_iocs(alerte).get("iocs", [])
    hypothese = resume.get("attack_hypothesis", "")
    mitre = mapper_mitre(alerte, hypothese)
    reco = generer_recommandations(alerte, mitre)

    non_verifies = verifier_ioc_dans_source(iocs, json.dumps(alerte, ensure_ascii=False))
    if non_verifies:
        logger.warning(f"IOC non vérifiés dans la source : {non_verifies}")
    iocs_verifies = [i for i in iocs if str(i.get("value", "")) not in non_verifies]

    try:
        analyse = AlertAnalysis(
            summary=resume["summary"],
            severity=classification["severity"],
            category=classification["category"],
            is_likely_false_positive=faux_positif["is_likely_false_positive"],
            false_positive_confidence=faux_positif.get("confidence", "low"),
            indicators=iocs_verifies,
            attack_hypothesis=hypothese,
            mitre_attack=mitre.get("mitre_attack", []),
            investigation_steps=reco.get("investigation_steps", []),
            recommendations=reco.get("recommendations", []),
            confidence=classification.get("confidence", "medium"),
            ioc_non_verifies=non_verifies,
        )
    except (ValidationError, KeyError) as e:
        logger.error(f"Échec de validation du schéma final : {e}")
        return None

    logger.info(f"Pipeline terminé — sévérité={analyse.severity}, faux_positif={analyse.is_likely_false_positive}")
    return analyse


def trier_alertes(alertes: list[dict]) -> dict:
    logger.info(f"Triage démarré pour {len(alertes)} alerte(s)")
    return trier_lot_alertes(alertes)
