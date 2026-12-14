# Tests sans appel réseau : schéma, validateur, MITRE, pipeline avec LLM simulé.

import json
import sys
from pathlib import Path

import pytest
from pydantic import ValidationError

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from src import pipeline
from src.schema import AlertAnalysis
from src.validator import (
    charger_candidats_mitre,
    filtrer_candidats_par_mots_cles,
    filtrer_mitre_hors_liste,
    nettoyer_reponse_json,
    verifier_ioc_dans_source,
)


def _analyse() -> dict:
    return {
        "summary": "Test", "severity": "high", "category": "authentication",
        "is_likely_false_positive": False, "false_positive_confidence": "high",
        "indicators": [{"type": "ip", "value": "185.10.10.5"}],
        "attack_hypothesis": "Brute force",
        "mitre_attack": [{"id": "T1110", "name": "Brute Force", "confidence": "high"}],
        "investigation_steps": [{"step": "Vérifier les logs", "tool_or_source": "Wazuh", "priority": "immediate"}],
        "recommendations": ["Bloquer après validation humaine"], "confidence": "high",
    }


def test_schema_ok():
    assert AlertAnalysis(**_analyse()).mitre_attack[0].id == "T1110"


def test_schema_rejette_severite_invalide():
    d = _analyse(); d["severity"] = "catastrophic"
    with pytest.raises(ValidationError):
        AlertAnalysis(**d)


def test_schema_rejette_type_ioc_invalide():
    d = _analyse(); d["indicators"] = [{"type": "phone", "value": "0123"}]
    with pytest.raises(ValidationError):
        AlertAnalysis(**d)


def test_nettoyage_json():
    assert nettoyer_reponse_json('```json\n{"a": 1}\n```') == '{"a": 1}'


def test_ioc_hallucine_detecte():
    assert verifier_ioc_dans_source([{"value": "185.10.10.5"}, {"value": "9.9.9.9"}], '{"srcip": "185.10.10.5"}') == ["9.9.9.9"]


def test_mitre_liste_fermee():
    ids = {c["id"] for c in charger_candidats_mitre()}
    assert len(ids) >= 30 and {"T1110", "T1021.004"} <= ids


def test_mitre_hors_liste_rejete():
    res = filtrer_mitre_hors_liste([{"id": "T1110"}, {"id": "T9999"}])
    assert [t["id"] for t in res] == ["T1110"]


def test_filtre_mots_cles():
    assert "T1110" in {c["id"] for c in filtrer_candidats_par_mots_cles(["brute", "force"])}
    assert len(filtrer_candidats_par_mots_cles([], limite=3)) == 3


def _fake_steps(monkeypatch, iocs, mitre):
    monkeypatch.setattr(pipeline, "resumer_alerte", lambda a: {"summary": "s", "attack_hypothesis": "brute force"})
    monkeypatch.setattr(pipeline, "classifier_alerte", lambda a: {"severity": "high", "category": "authentication", "confidence": "high"})
    monkeypatch.setattr(pipeline, "evaluer_faux_positif", lambda a: None)
    monkeypatch.setattr(pipeline, "extraire_iocs", lambda a: {"iocs": iocs})
    monkeypatch.setattr(pipeline, "mapper_mitre", lambda a, h: {"mitre_attack": mitre})
    monkeypatch.setattr(pipeline, "generer_recommandations", lambda a, m: {"investigation_steps": [], "recommendations": ["Proposer le blocage après validation"]})


def test_pipeline_complet_simule(monkeypatch):
    _fake_steps(monkeypatch, [{"type": "ip", "value": "185.10.10.5"}], [{"id": "T1110", "name": "Brute Force", "confidence": "high"}])
    analyse = pipeline.analyser_alerte({"srcip": "185.10.10.5"})
    assert analyse is not None
    assert analyse.severity == "high"
    # Biais prudent : faux positif jamais supposé quand l'étape échoue
    assert analyse.is_likely_false_positive is False and analyse.false_positive_confidence == "low"
    assert analyse.ioc_non_verifies == []


def test_pipeline_ecarte_ioc_hallucine(monkeypatch):
    _fake_steps(monkeypatch, [{"type": "ip", "value": "185.10.10.5"}, {"type": "ip", "value": "9.9.9.9"}], [])
    analyse = pipeline.analyser_alerte({"srcip": "185.10.10.5"})
    assert analyse.ioc_non_verifies == ["9.9.9.9"]
    assert [i.value for i in analyse.indicators] == ["185.10.10.5"]


def test_pipeline_echec_si_resume_absent(monkeypatch):
    monkeypatch.setattr(pipeline, "resumer_alerte", lambda a: None)
    monkeypatch.setattr(pipeline, "classifier_alerte", lambda a: {"severity": "low"})
    assert pipeline.analyser_alerte({}) is None
