---
name: application-diagnosis
description: Nutze diesen Skill fuer Diagnose einer internen Anwendung anhand von Knowledge-Profil, /opt-Konfiguration, lokaler HTML-Hilfe, Logs, Prozessen und Kommunikationspfaden.
compatibility: opencode
---

# Anwendungsdiagnose

1. Passendes Profil unter `knowledge/applications/` laden.
2. Sollprozesse, Units, Konfigurationspfade, Logs und Kommunikationspfade bestimmen.
3. Live-Zustand gegen Soll vergleichen.
4. Relevante Configs lesen, aber Secrets redigieren.
5. Lokale HTML-Hilfe fuer Bedeutung und gueltige Werte verwenden.
6. Log-, Netzwerk- oder PCAP-Analyse getrennt delegieren.
7. Soll/Ist-Abweichung mit Quellenangaben und Konfidenz berichten.

Lege einen eigenen Agent nur an, wenn die Anwendung eigene Berechtigungen oder Tools
benoetigt. Ansonsten Profil und Skill erweitern.
