# Lab Python : Génération automatique de règles Sigma

## Description
Ce projet fournit un script Python interactif pour générer automatiquement des règles Sigma avec intégration MITRE ATT&CK.  
Il détecte les comportements suspects, attaques ou malwares sur différents systèmes et plateformes.

## Technologies
- Python ≥ 3.8
- YAML (PyYAML)
- Sigma rules
- MITRE ATT&CK mapping

## Installation
```bash
git clone https://github.com/zabikissa/lab_sigma.git

cd lab_sigma
python3 -m venv sigma_env
source sigma_env/bin/activate  # Windows: sigma_env\Scripts\activate
pip install -r requirements.txt

## Utilisation
python generate_sigma_mitre.py
Le script demande :
1. Titre et description
2. Logsource
3. Champs de détection
4. Condition AND / OR
5. MITRE ATT&CK IDs

## Exemples
- examples/suspicion_ssh_connect.yml

## Conversion Sigma vers SIEM
python3 tools/sigmac -t es-qs examples/application.yml

## Auteur
zabikissa  – Email : zabikissa2024@outlook.com
