---
name: network-path-diagnosis
description: Nutze diesen Skill fuer aktuelle Erreichbarkeits-, DNS-, Routing-, Firewall-, Port- und Anwendungsverbindungsprobleme zwischen Hosts oder externen Schnittstellen.
compatibility: opencode
---

# Netzwerkpfad-Diagnose

Pruefe immer gegen das Sollmodell in `knowledge/networks.yaml`, `hosts.yaml`,
`services.yaml` und dem passenden Anwendungsprofil.

Reihenfolge:

1. Quelle, Ziel, Protokoll, Port und erwartete Richtung bestimmen.
2. Interface, Adresse und Linkzustand pruefen.
3. Route und naechsten Hop pruefen.
4. DNS-Aufloesung und verwendete Adresse pruefen.
5. Lokale und entfernte Listener pruefen.
6. Firewall- und SELinux-Indizien pruefen.
7. Transport- und Anwendungshandshake gezielt testen.
8. Bei historischem oder intermittierendem Problem an `pcap-analyst` delegieren.

Trenne Befund am Quellhost, Netzwerkpfad und Zielhost.

