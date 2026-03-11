
"""
Lab Python - Générateur Sigma automatique avec MITRE ATT&CK
Auteur : wilfrid Zabikissa
Date : 2026-03-11
Description : Script interactif pour générer des règles Sigma YAML.
"""

import yaml
import uuid
from datetime import datetime

# Liste des logsource possibles
LOGSOURCE_OPTIONS = ["windows", "linux", "application", "network", "cloud"]

def generate_sigma_rule(title, description, logsource, detection_dict, condition="selection", level="medium", tags=None):
    if tags is None:
        tags = ["auto-generated"]

    rule = {
        "title": title,
        "id": str(uuid.uuid4()),
        "status": "experimental",
        "description": description,
        "author": "Interactive Sigma Generator",
        "date": datetime.now().strftime("%Y-%m-%d"),
        "logsource": {"category": logsource},
        "detection": {
            "selection": detection_dict,
            "condition": condition
        },
        "level": level,
        "tags": tags
    }
    return yaml.dump(rule, sort_keys=False)

def select_logsource():
    print(" Choisissez un logsource ou tapez votre valeur :")
    for i, option in enumerate(LOGSOURCE_OPTIONS, start=1):
        print(f"{i}. {option}")
    choice = input("Numéro ou valeur : ").strip()
    if choice.isdigit() and 1 <= int(choice) <= len(LOGSOURCE_OPTIONS):
        return LOGSOURCE_OPTIONS[int(choice)-1]
    return choice

def get_value(field_name):
    value = input(f"Valeur pour {field_name} : ").strip()
    if value.isdigit():
        return int(value)
    return value

def main():
    print(" Générateur Sigma interactif avec MITRE ATT&CK\n")

    # Infos de base
    title = input("Titre de la règle : ").strip()
    description = input("Description : ").strip()
    logsource = select_logsource()
    level = input("Niveau de criticité (low, medium, high) : ").strip().lower()

    # Champs de détection
    detection_dict = {}
    print("\nEntrez les champs de détection (laisser vide pour finir) :")
    while True:
        field = input("Champ (ex: EventID, UserName, Message) : ").strip()
        if not field:
            break
        detection_dict[field] = get_value(field)

    # Condition AND / OR
    if len(detection_dict) > 1:
        cond_input = input("Condition entre champs ? (AND / OR) : ").strip().upper()
        if cond_input in ["AND", "OR"]:
            condition = f"({' and '.join(detection_dict.keys())})" if cond_input == "AND" else f"({' or '.join(detection_dict.keys())})"
        else:
            condition = "selection"
    else:
        condition = "selection"

    # MITRE ATT&CK
    mitre_tags = []
    print("\n Ajoutez des MITRE ATT&CK IDs (laisser vide pour finir) :")
    while True:
        mitre_id = input("MITRE ID (ex: T1078) : ").strip().upper()
        if mitre_id == "":
            break
        mitre_tags.append(f"attack.{mitre_id}")

    # Fusion des tags
    tags = ["auto-generated"]
    tags.extend(mitre_tags)

    # Génération YAML
    yaml_rule = generate_sigma_rule(title, description, logsource, detection_dict, condition, level, tags)

    # Nom du fichier
    file_name = input("\nNom du fichier YAML à générer (ex: rule.yml) : ").strip()
    if not file_name:
        file_name = "sigma_rule.yml"

    with open(file_name, "w") as f:
        f.write(yaml_rule)

    print(f"\n Règle Sigma générée dans {file_name} !\n")
    print(yaml_rule)

if __name__ == "__main__":
    main()
