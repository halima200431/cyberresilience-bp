# RESILIX AI â€” Identification des risques cyber

**Responsable :** Asma Bensassi Nour
**Ticket :** RESILIXAI-35
**Sprint :** Sprint 1

## 1. Objectif

Identifier et documenter les scÃ©narios de risques cyber associÃ©s aux actifs et aux services bancaires simulÃ©s.

## 2. MÃ©thodologie

L'identification des risques repose sur une approche inspirÃ©e d'ISO/IEC 27005, prenant en considÃ©ration les actifs, les menaces, les vulnÃ©rabilitÃ©s, les Ã©vÃ©nements redoutÃ©s et les consÃ©quences mÃ©tier potentielles.

Chaque scÃ©nario est associÃ© Ã  un actif informatique et Ã  un service bancaire.

## 3. PÃ©rimÃ¨tre

Le registre initial comprend dix scÃ©narios de risques rÃ©partis entre trois services :

- Portail bancaire : quatre risques.
- API de virements : trois risques.
- Reporting interne : trois risques.

## 4. Identification des scÃ©narios

Les scÃ©narios couvrent les attaques DDoS, l'exfiltration de donnÃ©es, les attaques par force brute, la fraude transactionnelle, les injections SQL, les abus d'API, les ransomwares, l'altÃ©ration des donnÃ©es, les fuites de donnÃ©es et la compromission des comptes privilÃ©giÃ©s.

## 5. Classification CIA

Les consÃ©quences des risques sont identifiÃ©es selon les critÃ¨res suivants :

- C : ConfidentialitÃ©.
- I : IntÃ©gritÃ©.
- A : DisponibilitÃ©.

Plusieurs critÃ¨res peuvent Ãªtre associÃ©s Ã  un mÃªme risque.

## 6. InteropÃ©rabilitÃ©

Le champ risk_id identifie chaque scÃ©nario de maniÃ¨re unique.

Le champ service_id assure la liaison avec le rÃ©fÃ©rentiel des services et le module BIA/PCA-PRA.

Le champ asset_id assure la liaison avec l'inventaire des actifs.

La combinaison attack_type et service_id permet de rechercher le scÃ©nario correspondant Ã  un incident SOC.

Le scÃ©nario RISK-001 respecte l'exemple DDoS dÃ©fini dans le contrat d'intÃ©gration existant.

## 7. Validation

Un validateur Python contrÃ´le la structure du registre, les identifiants, les relations entre risques, actifs et services, les impacts CIA et la compatibilitÃ© avec l'exemple du contrat DDoS.

Une suite de quatorze tests automatisÃ©s couvre les scÃ©narios positifs et nÃ©gatifs.

## 8. Limites

Toutes les donnÃ©es et vulnÃ©rabilitÃ©s dÃ©crites sont hypothÃ©tiques.

Les types d'attaques proposÃ©s devront Ãªtre harmonisÃ©s avec les labels dÃ©finitifs du module SOC.

La validation porte sur le registre initial et l'exemple d'incident disponible. Elle ne constitue pas une validation complÃ¨te de l'intÃ©gration SOC/GRC/BIA/n8n.

L'Ã©valuation quantitative des risques sera rÃ©alisÃ©e dans les prochaines sous-tÃ¢ches.

## 9. Livrables

- risk_register.csv
- validate_risks.py
- risk_scenarios.md
- tests/unit/test_grc_risks.py
- Preuves d'exÃ©cution dans docs/evidence/grc/
