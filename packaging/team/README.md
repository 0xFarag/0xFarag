# AuthzLedger Team 1.5.0.7 · Test

Team ist ein separat versionierter Arbeitsbereich für die gemeinsame defensive Befundprüfung. Die Pakete enthalten denselben Python-Dienst und dieselbe Weboberfläche. Die lokalen Daten liegen standardmässig unter `~/.authzledger-team-test-1507`. Produktbedingungen und Hinweise zu Drittmaterial stehen in `LICENSE` und `NOTICE.txt`.

## Was sich im Test ändert

Das Desktopfenster, die Einrichtung und die Team-Oberfläche verwenden das goldene A. **Testlauf starten** legt ein eigenes Lab-Dossier mit vier synthetischen Fällen an. Die Kennzahlen zeigen die gespeicherten Resultate. Der öffentliche JWK lässt sich bei der Übergabe separat herunterladen. Das Testprofil ist vom Standardprofil getrennt.

Für den Test ausschliesslich Beispieldaten verwenden. Debian und Arch verwenden den bisherigen Paketnamen. Auf einem Rechner mit vorhandener Team-Installation daher eine separate Test-VM verwenden. Quellpaket und PKGBUILD im gleichen Verzeichnis ablegen. Die Prüfsummen gehören zu den jeweiligen Testartefakten.

## Übernommene Funktionen aus 1.5.0.6

- Importieren Sie Nessus-v2-Berichte, Nikto-XML, positive Nuclei-HTTP-Treffer und normalisierte EDR-/SIEM-Ereignisse zu Cobalt Strike in das angemeldete Proof Studio. Kritische und hohe Nessus- und Nuclei-Hinweise im Scope führen direkt zur Beobachtung und zum Prüfstatus.
- Jede gespeicherte Dossierversion erhält einen Managementbericht. Aktive Teammitglieder können verfügbare Revisionen als druckbares HTML und JSON abrufen.
- Die **Dateiprüfung** erkennt Formate und auffällige Dateinamen lokal. Einen vorhandenen VirusTotal-v3-Dateibericht können Sie über den SHA-256 zuordnen. Eine optionale Online-Abfrage übermittelt auf ausdrücklichen Klick den Hash und erfordert einen für diese Nutzung lizenzierten Schlüssel beim Betreiber.

[Proof Studio, Dateiprüfung und Betrieb](https://github.com/0xFarag/0xFarag/blob/authzledger-team-test-1507/docs/Proof-Studio-Betrieb.md) · [Schlüsselrotation und Verifikation](https://github.com/0xFarag/0xFarag/blob/authzledger-team-test-1507/docs/Key-Rotation.md) · [ZAP-Berichte importieren](https://github.com/0xFarag/0xFarag/blob/authzledger-team-test-1507/docs/ZAP-API-Scan-Import.md)

Die Workbench erkennt zusätzlich BloodHound-Gruppen-JSON, Neo4j-APOC-Inventare und sqlmap-Ergebnis-CSV. Im selben Dossier lassen sich diese Quellen mit Burp Suite, ZAP, Nessus, Nuclei und Nikto auswerten. Der Abschnitt **Acht Werkzeuge im selben Dossier** in der Betriebsanleitung beschreibt die unterstützten Exporte.

## Integrität

Die Release-Seite führt für jede Datei einen SHA-256-Wert in `SHA256SUMS`. Unter Linux können Sie alle heruntergeladenen Pakete mit `sha256sum --ignore-missing -c SHA256SUMS` prüfen. Unter Windows berechnet `Get-FileHash .\AuthzLedger-Team-1.5.0.7-Windows-x64.exe -Algorithm SHA256` die Prüfsumme. Diese Prüfsummen dienen dem Abgleich mit der Veröffentlichung. Der Windows-Build enthält keine kommerzielle Authenticode-Signatur.

Über **Anleitungen** im Startfenster lassen sich die lokal installierten Leitfäden zu Burp, ZAP, Schlüsselrotation und Teamrollen lesen. Die mitgelieferten Drittanbieterhinweise stehen unter `THIRD-PARTY.md`. Im Windows- und Linux-Startfenster öffnet «Lizenz und Drittanbieterhinweise» die für das jeweilige Paket bereitgestellten Texte.

## Windows x64

Starten Sie `AuthzLedger-Team-1.5.0.7-Windows-x64.exe`. Das Desktopfenster führt beim ersten Start durch die Einrichtung des Administratorkontos. Anschliessend öffnet es den Arbeitsbereich in Ihrem Standardbrowser. Solange das Fenster geöffnet bleibt, läuft der Dienst auf einer privaten Loopback-Adresse. Schliessen Sie das Fenster, um ihn zu beenden.

## Burp Suite

1. Laden Sie `AuthzLedger-Burp-Export-1.5.0.7.jar` und `SHA256SUMS` aus demselben Testlauf. Vergleichen Sie die Prüfsumme der JAR-Datei mit der zugehörigen Zeile im Manifest.
2. Öffnen Sie in Burp **Extensions → Installed → Add**. Wählen Sie **Java**, wählen Sie die JAR-Datei und laden Sie die Erweiterung. Verwenden Sie eine Burp-Installation mit Java 21 oder neuer.
3. Markieren Sie unter **Proxy → HTTP history** vollständige Request-/Response-Paare innerhalb des freigegebenen Burp-Scopes. Wählen Sie im Kontextmenü **Export selected evidence to AuthzLedger…** und speichern Sie die XML-Datei an einem geschützten Ort.
4. Öffnen Sie den zugehörigen Fall in AuthzLedger Team und importieren Sie die Datei als **Burp Suite XML**. Exportdateien können Anmeldedaten und personenbezogene Inhalte enthalten. Kontrollieren Sie die Auswahl vor der Weitergabe.

[Quellcode, Build und Tests der Erweiterung](https://github.com/0xFarag/0xFarag/tree/authzledger-team-test-1507/integrations/burp)

## Debian oder Ubuntu

Installieren Sie mit `sudo apt install ./authzledger-team_1.5.0.7-1_all.deb`. Das Anwendungsmenü enthält anschliessend **AuthzLedger Team**. Alternativ startet `authzledger-team-desktop` das Fenster. Das Paket verwendet die vom Betriebssystem gepflegten Python-, Tk-, ReportLab- und Kryptografiepakete.

## Arch Linux

Installieren Sie mit `sudo pacman -U ./authzledger-team-1.5.0.7-1-any.pkg.tar.zst`. Für einen eigenen Build legen Sie `PKGBUILD` und `authzledger-team-1.5.0.7.tar.gz` zusammen in ein leeres Verzeichnis und führen als normaler Nutzer `makepkg -s` aus. Die Prüfsumme des Quellarchivs ist im Baurezept hinterlegt.

## Docker (Linux amd64)

Laden Sie das Docker-Archiv mit `docker load -i authzledger-team-1.5.0.7-linux-amd64.docker.tar.gz`. Das zusätzliche OCI-Archiv lässt sich mit OCI-kompatiblen Werkzeugen wie Skopeo importieren. Das mehrstufig gebaute Image enthält die Anwendung, ihre Python-Laufzeit und die eingebettete PDF-Schrift. Es läuft unter UID 10001 und speichert die Teamdaten in `/data`.

```sh
docker volume create authzledger-team-test-1507-data
docker run --rm -it -v authzledger-team-test-1507-data:/data authzledger-team:1.5.0.7 --bootstrap
```

Für die Portweiterleitung benötigt der Dienst ein TLS-Zertifikat mit passendem Hostnamen und einen für UID 10001 lesbaren Schlüssel. Mounten Sie den vorbereiteten Zertifikatsordner schreibgeschützt. Das Beispiel veröffentlicht den Port auf der Loopback-Adresse des Docker-Hosts.

```sh
docker run --rm --name authzledger-team \
  -v authzledger-team-test-1507-data:/data \
  -v "$PWD/tls:/tls:ro" \
  -p 127.0.0.1:8765:8765 authzledger-team:1.5.0.7 \
  --host 0.0.0.0 --port 8765 --certfile /tls/cert.pem --keyfile /tls/key.pem
```

Öffnen Sie die HTTPS-Adresse, deren Hostname im Zertifikat steht. Vor einem Rechnertausch oder Update den Dienst sauber beenden und das vollständige Datenverzeichnis einschliesslich der Schlüssel geschützt sichern.

## Quellarchiv

Der Server unterstützt Python 3.10 und höher. In einem virtuellen Python-Umfeld installieren Sie die Abhängigkeiten aus `team/requirements.txt`. Für das Desktopfenster ist eine Python-Installation mit Tk erforderlich. `python -m team.server --bootstrap` erstellt das erste Konto. `python -m team.server` startet den Dienst.

## Erster Prüflauf

1. Öffnen Sie die Anwendung, richten Sie beim ersten Start das Administratorkonto mit Ihrer E-Mail-Adresse ein und melden Sie sich an.
2. Legen Sie im Proof Studio ein **synthetisches Lab** an. Die bereitgestellten Beobachtungen stehen sofort für den ersten Durchlauf bereit. Für Kundenfälle legen Sie ein eigenes Mandat mit dem genehmigten Scope an.
3. Öffnen Sie **Managementbericht (HTML)** und prüfen Sie Dossierversion, Beobachtungen und Belegstatus. **Berichtsdaten (JSON)** liefert die gleiche Revision für die Weiterverarbeitung.
4. Zum Erproben einer Übergabe werten Sie die Lab-Controls aus, speichern den Retest und signieren das Paket. Prüfen Sie das heruntergeladene ZIP mit dem unabhängig bestätigten öffentlichen Schlüssel des Teams. Der private Signierschlüssel bleibt beim Team.

© Nasser Aldin Farag (0xFarag). All rights reserved.
