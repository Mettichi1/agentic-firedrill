# Agentic Fire Drill

**Votre SOC verrait-il une attaque menée par un agent IA ? Vérifiez-le en dix minutes, sans rien attaquer.**

L'outil envoie à votre SIEM de **faux logs web** qui imitent le comportement d'agents d'attaque comme ARTEX. Vous comparez ensuite vos alertes au score et voyez ce qui vous échappe.

- **Sans danger :** il n'écrit que des lignes de log. Aucune requête n'est envoyée à un serveur web, et le dépôt ne contient aucun exploit.
- **Compatible avec tous les environnements :** Splunk, Sentinel, QRadar, Elastic, F5 BIG-IP ou un simple fichier. Un seul fichier Python, sans dépendance.
- **Le comportement d'abord :** un attaquant change un user agent en une ligne. Seul un exercice sur neuf repose sur des noms.

## Essayer (Python 3.8 ou plus)

```bash
python3 firedrill.py generate -f json -o drill.log
python3 firedrill.py check --drill drill.log
```

## Tester votre SIEM

1. **Prévenez votre SOC :** l'exercice est fait pour déclencher des alertes.
2. **Envoyez l'exercice** (environ dix minutes) :
   `python3 firedrill.py send --to udp://siem.example:514 -f f5`
3. **Calculez le score** avec les IP signalées par votre SIEM :
   `python3 firedrill.py score 198.51.100.11 198.51.100.13`

Les adresses 203.0.113.x représentent du trafic normal : les signaler compte comme une fausse alerte.

## Chercher dans vos vrais logs

`python3 firedrill.py check access.log --allow 192.0.2.10 --html rapport.html`

Tout reste sur votre machine.

## Limites

- Un résultat est une piste, pas la preuve qu'une IA est à l'origine du trafic.
- Un score de 9/9 ne veut pas dire que vous êtes protégé : les vraies attaques sont moins régulières.
- Les requêtes SIEM n'ont pas encore été vérifiées sur des plateformes réelles. Vos corrections sont les bienvenues.

En cas de détection réelle, suivez le [playbook de réponse](playbook.md) (en anglais).

La documentation complète est en anglais : [README](../README.md).
