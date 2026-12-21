# Architecture finale · RESILIX AI SOC V3.7

Le laboratoire sépare les observations, les inférences expérimentales, la qualification humaine et l'orchestration simulée. Studio est l'interface de l'analyste. FastAPI expose les états et applique les autorisations. n8n orchestre en arrière-plan.

```mermaid
flowchart LR
    A["Banque locale et capteurs<br/>Suricata, Wazuh, Tstat, AMiner"] --> B["Splunk"]
    B --> C["Pipeline SQLite · fenêtres UTC de 30 s"]
    A --> E["Audit natif de couverture"]
    C --> E
    E --> F["Features et V8.1 · scores conditionnels"]
    R["Npcap loopback bancaire"] --> S["RF E0 · archives expérimentales"]
    B --> I["Investigation Studio"]
    F --> I
    S --> I
    I --> Q["Qualification SOC et preuves"]
    Q --> G["FastAPI · GRC, BIA et OPA"]
    G --> H["Approbation préalable · dépôt isolé"]
    H --> N["n8n · revue de crise simulée"]
    N --> W["Revue humaine dans Studio"]
    W --> L["Statut terminal et compte rendu corrélé"]
```

V8.1 transforme 12 mesures en 56 features. La politique gelée utilise le seuil strict `0.8223336775570512` et un hold de 120 secondes. Le pipeline conserve les trous de couverture. Les relais Wazuh éligibles fournissent le décompte Suricata de V8.1, sans second comptage d'EVE. RF E0 infère sur 78 colonnes ordonnées issues des flux TCP bancaires admissibles. Studio distingue le lot courant, les archives expérimentales et les prédictions persistées.

Le dossier V8.1 conserve sa preuve et la référence de la fenêtre. Studio ajoute le contexte RF et les observations Splunk disponibles sur le même intervalle. Le rapprochement est temporel et s'appuie sur un extrait borné. La qualification exige des preuves interprétées par le SOC. GRC apporte le risque, BIA les impacts et les objectifs RTO/RPO, OPA la décision et sa justification.

Le dépôt isolé enregistre la qualification, l'approbation préalable et la réservation unique de la remise. L'orchestration de crise exige la décision applicable `request_crisis_review`. L'approbation finale est individuelle, motivée et soumise à échéance. Les comptes rendus sont corrélés par incident et événement. La simulation est obligatoire et `execution_allowed=false` s'applique au parcours.

Voir [recette finale](RECETTE_FINALE.md), [guide utilisateur](GUIDE_UTILISATEUR.md) et [validation scientifique](VALIDATION_SCIENTIFIQUE_FINALE.md).
