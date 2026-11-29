# Stripe-Betrieb für AuthzLedger

© Nasser Aldin Farag (0xFarag). All rights reserved.

## Händler und Auszahlung

Die Website legt Checkout Sessions direkt im Schweizer Stripe-Händlerkonto an, dessen Konto-ID zu ihrem serverseitigen API-Schlüssel gehört. Die Sitzung verwendet weder Stripe Connect Transfers noch Plattformgebühren. Stripe führt das Händlerguthaben und zahlt aus gemäss den im Dashboard hinterlegten Bankdaten, Kontoprüfungen und Auszahlungsbedingungen. Das AuthzLedger-Backend liest keine IBAN.

Checkout und Kundenportal werden erst nach den jeweiligen Kontoprüfungen angeboten. Nach der Rückkehr prüft der Server die konkrete Sitzung und ihre Position direkt bei Stripe. Bei neuen Käufen verbindet der Server den Kauf mit dem per Passkey angemeldeten AuthzLedger-Konto. Im Kundenbereich sieht der Käufer den bezahlten Tarif, die Anzahl lizenzierter Plätze und das Ablaufdatum. Eine offene, abgebrochene oder verzögerte Zahlung bleibt als solche erkennbar. Geschützte Fachzugänge erfordern weiterhin das bestehende Freigabeverfahren.

## Dashboard einrichten

1. Das neue AuthzLedger-Konto im Schweizer Stripe-Dashboard auswählen. Der Inhaber schliesst die Identitätsprüfung ab, hinterlegt sein Auszahlungskonto und prüft die Firmenangaben. Die Währung, das Land, die maskierte Kontonummer und die Zuordnung als Standardkonto für CHF mit dem eigenen Bankbeleg vergleichen. Den tatsächlichen Eingang mit der ersten regulären Stripe-Auszahlung im Kontoauszug abgleichen. Persönliche Bankdaten und Geheimnisse ausschliesslich in den authentifizierten Anbieteroberflächen eingeben.
2. Im ausgewählten Test- oder Livemodus zwei **aktive** Produkte mit je einem wiederkehrenden lizenzierten Stückpreis anlegen. Solo kostet CHF 1’200 pro Jahr, Team CHF 4’800 pro Jahr. Ein Stück, ein Jahr, reguläre Dezimalpreise ohne Mengenstaffel oder Umrechnung. Vertraglich vereinbarte Pilotgutschriften vor dem Abschluss über die individuelle Anschlussrechnung bearbeiten.
3. In den öffentlichen Geschäftsdaten die Zahlungs-/Abonnementbedingungen, Datenschutzseite, Rechnungsangaben und Supportkontakt pflegen. Der Checkout verlangt Zustimmung zu den hinterlegten Bedingungen. Steuerverhalten der Preise, gegebenenfalls erforderliche Steuerregistrierungen, Zahlungsmittel und die Anzeige der jährlichen Verlängerung im Testmodus abstimmen. Beim Einsatz von Stripe Tax die Preisbasis und den letzten angezeigten Gesamtbetrag prüfen.
4. Im Kundenportal Rechnungsverlauf, Zahlungsmittel und Kündigungsbedingungen passend zu den abgeschlossenen Verträgen konfigurieren. Login-Link aktivieren. Die ID dieser Portal-Konfiguration ins Projekt übernehmen. Die Website liest den Login-Link bei Stripe mit dem Schlüssel des bestätigten Kontos. Die E-Mail-/Code-Prüfung übernimmt Stripe. Ein Konto mit offenem Auszahlungsschritt darf seinen bestehenden Kunden das Portal weiterhin anbieten.

## Vercel-Projekt konfigurieren

Die integrierten Systemvariablen von Vercel bereitstellen, damit `VERCEL_ENV` zuverlässig zwischen Production und Preview unterscheidet. Alle unten aufgeführten Werte im richtigen Deployment-Environment setzen und anschliessend neu bereitstellen. Einen geheimen API-Schlüssel als Sensitive Environment Variable anlegen. Der Schlüssel braucht Schreibzugriff für Checkout Sessions und Lesezugriff für das eigene Stripe-Konto, Checkout Sessions, Preise, Produkte, die Portal-Konfiguration, Abonnements, Rechnungen, Rechnungszahlungen, PaymentIntents, Charges und Disputes. Den eingeschränkten Schlüssel mit derselben Operation im Testkonto prüfen.

| Umgebungsvariable | Wert oder Zweck |
|---|---|
| `AUTHZ_BILLING_MODE` | `test` auf der Testwebsite oder `live` in Production. Entfernen deaktiviert beide Zahlungswege nach dem nächsten Deployment. |
| `AUTHZ_BILLING_TEST_ORIGIN` | Nur für Test, vollständiger fester HTTPS-Origin einer kontrollierten Preview-Domain ohne Pfad und abschliessenden Slash. |
| `AUTHZ_BILLING_TEST_ACCOUNT_SECRET`, `AUTHZ_BILLING_TEST_ACCOUNT_BLOB_TOKEN` | Eigener Passkey-Signaturschlüssel und privater Kontenspeicher für die Preview. Für das getestete Deployment auch unter `BLOB_READ_WRITE_TOKEN` einen für Tests bestimmten privaten Speicher für Zahlungszuordnungen hinterlegen. |
| `STRIPE_MERCHANT_ACCOUNT_ID` | Bestätigte Konto-ID des eigenen Schweizer Händlers, beginnend mit `acct_`. |
| `STRIPE_SECRET_KEY` | Privater Schlüssel im gleichen Konto und Modus. |
| `STRIPE_PUBLISHABLE_KEY` | Öffentlicher Schlüssel für die eingebettete Kasse, aus demselben Konto und Modus. Bei Stripe-gehosteter Kasse entbehrlich. |
| `AUTHZ_CHECKOUT_UI` | `hosted` für die Kasse auf checkout.stripe.com, `embedded` für das eingebettete Formular mit gültigem öffentlichem Schlüssel. Ohne Vorgabe verwendet die Website bei fehlendem öffentlichem Schlüssel die gehostete Kasse und bei passendem Schlüssel die eingebettete. |
| `STRIPE_WEBHOOK_SECRET` | Signaturgeheimnis des Snapshot-Webhook-Endpunkts für das eigene Konto und diesen Modus. |
| `BLOB_READ_WRITE_TOKEN` | Zugriff auf den privaten Vercel-Blob-Speicher für die Zuordnung bezahlter Abos und ältere manuelle Aufträge. |
| `AUTHZLEDGER_ACCOUNT_SECRET` | Bestehendes Kontogeheimnis für die angemeldete Passkey-Sitzung. |
| `STRIPE_PRICE_SOLO`, `STRIPE_PRICE_TEAM` | Unterschiedliche Preis-IDs der zwei Jahresabos, beginnend mit `price_`. |
| `STRIPE_PORTAL_CONFIGURATION` | Portal-Konfigurations-ID im selben Modus, beginnend mit `bpc_`. |
| `STRIPE_AUTOMATIC_TAX` | `true` aktiviert Stripe Tax für Checkout. Ohne `true` erstellt dieser Checkout keine automatische Steuerberechnung. Die steuerliche Behandlung vor Aktivierung festlegen. |

Neue Live-Käufe werden auf `authzledger.com` im angemeldeten Passkey-Konto begonnen. Die Anmeldesitzung gilt nur auf diesem Host. Testmodus funktioniert ausschliesslich auf der bewusst angegebenen separaten Testdomain ausserhalb von Production. AuthzLedger prüft die Passkey-Sitzung für den Kauf und die Lizenzansicht. Stripe authentifiziert den Abrechnungskunden beim Zugang zum Abrechnungsportal.

## Freigabe und Betrieb

- `node --test qa/billing-api.cjs qa/billing-readiness.cjs qa/stripe-fulfillment.cjs qa/stripe-license.cjs` prüft die Funktionen mit simulierten Stripe-Antworten. Mit echten Testschlüsseln danach Solo und Team, Rechnungsadresse, Währung, Steueranzeige, jährliche Wiederholung, Abbruch, erforderliche Bestätigung und den Rücksprung prüfen. Einen Testkunden zur E-Mail-/Code-Anmeldung im Kundenportal verwenden, soweit die Sandbox dies zulässt.
- Testzahlungen nur im Stripe-Testmodus. Keine Testkartendaten im Livebetrieb verwenden. Eine bestätigte Freigabe umfasst getrennt den Händlerstatus, die öffentliche Preis- und Steueranzeige, den Kundenportalumfang, die Abwicklung der Lizenzleistung und die produktive Kaufbereitschaft.
- Die Versionsbindung lautet `2026-11-18.endive` mit `ui_mode=hosted_page` oder `ui_mode=embedded_page`. Geheimnisse und Sitzungsantworten nicht protokollieren. Stripe.js kommuniziert bei der Bezahlung direkt mit Stripe.
- Im Vercel-Projekt für `POST /api/create-checkout` ein verteiltes IP-Limit im WAF mit wirksamer Blockieraktion konfigurieren. Eine Ausgangseinstellung sind 10 Versuche pro Minute je IP. Auf legitime Nutzer hinter gemeinsamem NAT abstimmen. Wirkung am Projekt prüfen. Der lokale Zähler (10 Anfragen pro Minute/IP/warmer Funktionsinstanz) läuft nur ergänzend und kann von einer anderen Instanz oder einem Kaltstart zurückgesetzt werden. Der Server prüft beim Start des Kaufs sowohl die Herkunft der Anfrage als auch die Passkey-Sitzung. Ein kryptografisch zufälliger Request-Identifier pro Kaufabsicht macht Wiederholungen innerhalb des Stripe-Idempotenzfensters sicher. Bewusste neue Kaufvorgänge erhalten eine neue ID.
- Bei falscher Zuordnung, Störung oder fehlender Bereitschaft gibt der Checkout eine neutrale Fehlermeldung zurück. Bei einer Rückbuchung, Kündigung oder fehlgeschlagenen Verlängerung den Abostatus im Stripe-Dashboard prüfen. Die kaufmännische Bearbeitung der bestätigten Erstbestellung ist unten beschrieben. Der Kundenbereich prüft die laufende Leistungsperiode und das Ergebnis späterer Zahlungen direkt bei Stripe.

## Zahlungsarten für die bestehenden CHF-Jahresabos

Checkout lässt Stripe die im Händlerkonto aktivierten und für die jeweilige Transaktion geeigneten Zahlungsarten anzeigen. Eine konfigurierte Präferenz und die tatsächliche Verfügbarkeit sind getrennte Angaben. Bei Karten, Apple Pay, Google Pay und Link die Live-Konfiguration und anschliessend die passende Kundenumgebung prüfen. Für das eingebettete Formular die tatsächlich verwendeten Domains in Stripe registrieren. Für PayPal die Verknüpfung mit dem richtigen Geschäftskonto, die Freigabe für wiederkehrende Zahlungen und die gewünschte Gutschrift auf Stripe oder PayPal prüfen.

Stripe weist TWINT als genehmigungspflichtiges B2C-Angebot in CHF aus. Der ausgewiesene Höchstbetrag beträgt CHF 5’000 je Transaktion. Für die Firmenangebote von AuthzLedger keine TWINT-Verfügbarkeit versprechen. SEPA-Lastschrift wird in EUR belastet. Pilot und Consultancy behalten die vereinbarten Offerten. Die Website verwendet für Solo und Team die publizierten Jahrespreise und überprüft die ausgewiesene steuerexklusive Preisbasis. Bei einer unbestimmten Preisbasis benötigt der Schlüssel lesenden Zugriff auf die Steuer-Standardeinstellungen, sofern die Kontovorgabe herangezogen wird.

[Zahlungsarten dynamisch anzeigen](https://docs.stripe.com/payments/payment-methods/dynamic-payment-methods) · [Domainregistrierung](https://docs.stripe.com/payments/payment-methods/pmd-registration) · [PayPal](https://docs.stripe.com/payments/paypal) · [TWINT](https://docs.stripe.com/payments/twint) · [SEPA](https://docs.stripe.com/payments/sepa-debit) · [Auszahlungskonto](https://docs.stripe.com/payouts)

## Bezahlte Jahreslizenzen

Als Ziel im Stripe-Dashboard `https://authzledger.com/api/stripe-fulfillment` für das eigene Livekonto eintragen. Für die Sandbox die entsprechende Preview-Adresse und ein eigenes Signaturgeheimnis verwenden. Die Snapshot-Ereignisse `checkout.session.completed` und `checkout.session.async_payment_succeeded` abonnieren. Die Funktion prüft die Signatur der ursprünglichen HTTP-Nachricht und liest Zahlstatus, Positionen und Abonnement von Stripe. Erst nach bestätigter Zahlung speichert sie die Zuordnung des Abos zum angemeldeten Konto. Mehrfache Zustellung derselben Sitzung ist zulässig.

Neue Zuordnungen liegen im privaten Speicher unter `authzledger/licenses/v1/{mode}/{merchant}/{accountId}/{subscription}.json`. Der Kauf gehört zur unveränderlichen Kontokennung aus der serverseitig geprüften Passkey-Sitzung. Historische Bestellungen ohne Kontobindung landen weiterhin unter `authzledger/fulfillment/v1/{mode}/{merchant}/{session}.json`. Der Betreiber prüft dafür Rechnung und Vertrag und klärt die Lizenzzuordnung mit dem Käufer.

Der Kundenbereich liest beim Abruf das zugehörige Stripe-Abo, dessen aktuelle Rechnung, die konkrete Rechnungsposition und die von Stripe eingezogene Zahlung. Solo umfasst einen Platz, Team bis zu fünf. Die Zuordnung weiterer namentlicher Nutzer sowie die Prüfung für geschützte Fachzugänge richten sich nach dem Vertrag und dem vorhandenen Freigabeverfahren. Eine Kündigung auf Periodenende lässt die Lizenz bis zum bezahlten Ende laufen. Eine offene Folgezahlung verlängert sie nicht. Bei Rückerstattungen, Teilgutschriften oder offenen Zahlungsstreitigkeiten ist eine kaufmännische Klärung erforderlich. Ein zugunsten des Händlers erledigter Streitfall erlaubt eine erneute Prüfung der bezahlten Restlaufzeit. Unklare oder nicht zuordenbare Buchungen erfordern ebenfalls einen Abgleich mit dem Vertrag.

Für die Abnahme in der Sandbox je einen Solo- und Team-Kauf mit getrennten Passkey-Konten ausführen. Im Käuferkonto Tarif, Platzanzahl und Gültigkeit prüfen. Im zweiten Konto darf die fremde Lizenz nicht erscheinen. Webhook bei geschlossenem Browser zustellen und denselben erfolgreichen Vorgang erneut senden. Eine verzögert bestätigte Zahlung, eine fehlgeschlagene Verlängerung, eine Erstattung und eine Kündigung zum Periodenende prüfen. Zustellprotokoll bei Stripe, Kundenansicht und Rechnung müssen zusammenpassen. Eine Störung der Stripe-API oder des privaten Speichers muss im Kundenbereich als vorübergehend nicht überprüfbarer Lizenzstatus erkennbar sein.

[Checkout Sessions](https://docs.stripe.com/api/checkout/sessions/create) · [Abonnements](https://docs.stripe.com/api/subscriptions/object) · [Rechnungszahlungen](https://docs.stripe.com/api/invoice-payment/list) · [Kundenportal](https://docs.stripe.com/customer-management/activate-no-code-customer-portal)
