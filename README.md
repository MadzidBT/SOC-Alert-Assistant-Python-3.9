# SOC Alert Assistant

Pipeline d'analyse d'alertes SIEM assisté par IA : résumé, classification, évaluation de faux positif, extraction d'IOC, mapping MITRE ATT&CK et recommandations d'investigation, via des appels LLM spécialisés à responsabilité unique.


## Principe directeur

```
Fact → Source → Model interpretation → Analyst decision
Detection → AI Analysis → Recommendation → Human Validation → Response
```

Le projet ne déclenche **jamais** d'action automatique (blocage, suppression, isolation) : chaque sortie est destinée à la validation d'un analyste.

## Architecture

```
Alerte SIEM (JSON)
  → Résumé              (prompts/summarize.txt)
  → Classification      (critères de sévérité explicites)
  → Faux positif        (contexte : IP internes, maintenance, comptes de service)
  → Extraction d'IOC    (typés, vérifiés contre la source)
  → Mapping MITRE       (liste fermée de 34 techniques réelles)
  → Recommandations     (actionnables, formulées pour validation humaine)
  → Validation pydantic → AlertAnalysis
```

Un mode `--batch` raisonne sur un lot d'alertes pour détecter les corrélations (même IP/utilisateur) et produire un ordre de priorité.

## Installation

```bash
python3 -m venv venv && source venv/bin/activate
pip install -r requirements.txt
cp .env.example .env     # puis renseignez LLM_API_KEY
```

Le client (`src/llm_client.py`) cible l'API Anthropic `/v1/messages`. Pour un autre fournisseur, adaptez uniquement ce fichier.

## Utilisation

```bash
python main.py samples/alert_ssh_bruteforce.json
python main.py --batch samples/alerts_batch_correlated.json
```

## Tests

```bash
pip install pytest
pytest tests/ -v
```

11 tests, sans appel réseau (le LLM est simulé) : schéma, anti-hallucination des IOC, rejet des IDs MITRE hors liste, pipeline complet, biais prudent sur le faux positif.

## Garde-fous

- 6 prompts à responsabilité unique, chargés depuis `prompts/` (jamais en dur)
- Mapping MITRE restreint à `data/mitre_candidates.json` ; toute technique hors liste est **rejetée par le code**, pas seulement par le prompt
- Chaque IOC cité par le LLM est vérifié contre le texte de l'alerte ; les IOC non vérifiés sont écartés et signalés dans `ioc_non_verifies` (champ calculé par le code, jamais par le LLM)
- Si l'évaluation de faux positif échoue, l'alerte n'est jamais présumée bénigne
- Aucune action destructive automatique ; aucun secret dans les logs

## Personnalisation

Adaptez `data/false_positive_context.json` (plages IP de scan autorisées, fenêtres de maintenance, comptes de service) à votre environnement.


## Python compatibility

This project supports Python 3.9. Install dependencies with `python3.9 -m pip install -r requirements.txt`, then run tests with `python3.9 -m pytest tests/ -v`.
