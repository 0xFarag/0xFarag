# AuthzLedger · Öffentliche Website

<img src="public/assets/authzledger-logo.png" alt="AuthzLedger" width="96" height="96">

Dieser Zweig enthält die Produktwebsite und den eigenständig installierbaren AuthzLedger-Teamdienst. Der statische Build erzeugt die Download-Dateien und Sprachseiten in `dist/`. Die gehostete Website ergänzt separate Dienste für Konto und Bestellung. Die öffentliche Website und das historische Lab sind unabhängig von den privaten Fällen und Benutzerdaten der Teaminstallation.

Der [Teamdienst](team/) speichert Benutzer, Teamzugehörigkeiten und Belege lokal in SQLite. Die [Rollenspezifikation](docs/Team-Login-RBAC.md) und die [Installationsanleitung](packaging/team/README.md) beschreiben Anmeldung, Betrieb und Paketprüfung. Die Pakete der Team-Edition haben einen eigenen Release-Tag. Die Versionsnachweise der stabilen Workbench 1.5.0 bleiben getrennt.

Das stabile Produkt liegt im [Release v1.5.0](https://github.com/0xFarag/0xFarag/releases/tag/v1.5.0). Die Freigabe des Produktes hat einen separaten Versions- und Signaturprozess. Die Projektadresse ist authzledger.com.

## Prüfbare Übergaben

[Signiertes Muster prüfen](https://authzledger.com/pruefen/) · [Anleitung für Empfänger](https://authzledger.com/#recipient-guide) · [Sicherheitsfragen](https://authzledger.com/#security-review) · [Pilotauftrag als Entwurf](scripts/handover/pilot-sow-de.pdf)

Der synthetische Fall trennt eine im Retest bestätigte Korrektur von einem ausgelassenen Export. Die Empfängerprüfung ist kostenlos. Die Signatur sichert die Integrität des Inventars. Die fachliche Bewertung bleibt beim Empfänger.

Die Inhalte für Deutsch, Englisch, Französisch, Italienisch und Arabisch liegen in [editions.json](scripts/handover/editions.json) und [buyerdata.json](scripts/handover/buyerdata.json). Der zweite Build-Schritt setzt den Einstieg, die Anleitung und die druckbaren Antworten in die lokalisierten Seiten ein. Er schreibt einen eigenen Sprachkatalog und lässt den Katalog der Workbench unverändert.

Der statische Build verweist für den Pilot und die Musterprüfung auf authzledger.com. Im gehosteten Build werden die lokalen Pfade verwendet. Dort läuft [publish.cjs](scripts/handover/publish.cjs) einmal nach den Pilot- und Rechnungsseiten. Bei geänderten Vorlagen bricht die Verarbeitung ab. Vor einem neuen Lauf die Sprachseiten frisch erzeugen. Der statische Build allein enthält nicht alle Dienste der gehosteten Website.

## Lokal ansehen

```sh
node scripts/build-downloads.mjs
node scripts/build-locales.mjs
node qa/handover.cjs
python -m http.server 8000 --bind 127.0.0.1 --directory dist
```

## Rechte

ALL RIGHTS RESERVED. © Nasser Aldin Farag (0xFarag).

Für eigene geschützte Beiträge gelten die Bedingungen in [LICENSE](LICENSE). Hinweise zu Drittmaterial stehen in [NOTICE.txt](NOTICE.txt).
