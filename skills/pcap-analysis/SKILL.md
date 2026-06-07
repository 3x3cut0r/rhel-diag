---
name: pcap-analysis
description: Nutze diesen Skill fuer jede historische Netzwerkdiagnose anhand von PCAP/PCAPNG- oder DumpCap-Dateien, insbesondere bei Verbindungsabbruechen, Retransmissions, Resets, fehlendem Traffic, falschen Zielen, Protokollfehlern und Cross-Host-Capture-Vergleichen.
compatibility: opencode
---

# PCAP-Analyse

## Ziel

Create reliable network findings without loading large captures or payloads into model
context.

## Verbindliche Reihenfolge

1. Incident-ID, Zeitfenster und erwarteten Kommunikationspfad aus `knowledge/` bestimmen.
2. `pcap_catalog` mit engem Zeitfenster verwenden.
3. Kandidaten mit `pcap_inspect` auf Zeitabdeckung, Groesse, Snap-Length und Chronologie pruefen.
4. Mit `pcap_conversations` relevante Flows identifizieren.
5. Mit `pcap_anomalies` nur bekannte Anomalieklassen untersuchen.
6. `pcap_extract` fuer einen kleinen Zeitausschnitt nutzen und dessen `generated_file`
   als Eingabe fuer den naechsten Schritt verwenden.
7. `pcap_filter` nur mit engem Display-Filter verwenden; auch hier liegt der neue
   Ausschnitt in `generated_file`.
8. `pcap_frames` auf wenige relevante Frames begrenzen.
9. Bei mehreren Capture-Punkten `pcap_compare` nutzen und Zeitversatz beachten.
10. Temporäre PCAP-Extrakte sind nur unter `tmp/<incident-id>/pcap/` erlaubt.

## Interpretation

- Retransmission ist ein Symptom; sie beweist nicht allein Paketverlust im Netzwerk.
- Duplicate ACK zeigt Empfangsluecken oder Reordering, nicht automatisch die Ursache.
- Derselbe Frame in mehreren Host-Captures ist keine fehlerhafte Duplizierung.
- SYN ohne Antwort kann Ziel, Route, Firewall oder Capture-Luecke bedeuten.
- TCP Reset muss anhand Richtung und sendendem Endpunkt bewertet werden.
- Kein sichtbarer Traffic beweist nur dann fehlenden Versand, wenn Capture-Punkt,
  Filter, Zeitraum und Snap-Length geeignet sind.

## Ausgabe

Keine Rohpayloads. Belege mit Capture-Datei, Host, Zeitraum, Display-Filter,
Frame-Nummern, Fakten, Konfidenz und alternativen Erklaerungen.
