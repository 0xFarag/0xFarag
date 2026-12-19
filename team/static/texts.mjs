// © Nasser Aldin Farag (0xFarag). All rights reserved.
import {reputationMessages} from './file-reputation-texts.mjs';
export const languages = ["de", "en", "fr", "it", "ar"];
export const messages = {
  ...reputationMessages,
  "gateDescription":["Prüfe Belege, dokumentiere Retests und übergib signierte Berichte.","Review evidence, record retests and hand over signed reports.","Examinez les preuves, consignez les nouveaux tests et remettez des rapports signés.","Esamina le prove, registra i nuovi test e consegna rapporti firmati.","راجع الأدلة وسجّل إعادة الاختبار وسلّم التقارير الموقّعة."],
  "proofStudio": ["Proof-Workbench","Proof workbench","Atelier de preuve","Atelier delle prove","مساحة الأدلة"],
  "loginIdentity": ["E-Mail oder bestehender Benutzername","Email or existing username","E-mail ou identifiant existant","E-mail o nome utente esistente","البريد الإلكتروني أو اسم المستخدم الحالي"],
  "zapRisk": [
    "ZAP-Risiko",
    "ZAP risk",
    "Risque ZAP",
    "Rischio ZAP",
    "مخاطر ZAP"
  ],
  "zapConfidence": [
    "ZAP-Konfidenz",
    "ZAP confidence",
    "Confiance ZAP",
    "Confidenza ZAP",
    "ثقة ZAP"
  ],
  "zapLead": [
    "Verknüpfter ZAP-Hinweis",
    "Linked ZAP alert",
    "Alerte ZAP associée",
    "Segnalazione ZAP collegata",
    "تنبيه ZAP المرتبط"
  ],
  "noZapLink": [
    "Ohne ZAP-Verknüpfung",
    "No ZAP link",
    "Sans lien ZAP",
    "Nessun collegamento ZAP",
    "دون ربط بتنبيه ZAP"
  ],
  "zapMismatch": [
    "ZAP-Hinweis und Beobachtung müssen dieselbe HTTP-Methode und Ziel-URL haben.",
    "The ZAP alert and observation need the same HTTP method and target URL.",
    "L’alerte ZAP et l’observation doivent partager la même méthode HTTP et la même URL cible.",
    "La segnalazione ZAP e l’osservazione devono avere lo stesso metodo HTTP e URL di destinazione.",
    "يجب أن يتطابق تنبيه ZAP والملاحظة في طريقة HTTP وعنوان الهدف."
  ],
  "duplicate": [
    "Identische Quelle bereits im Fall vorhanden.",
    "This source already exists in the case.",
    "Cette source figure déjà dans le dossier.",
    "Questa fonte è già presente nel caso.",
    "هذا المصدر موجود بالفعل في الحالة."
  ],
  "controlHelp": [
    "Für die Bestätigung wählen Sie zwei unterschiedliche aufgezeichnete HTTP-Antworten desselben freigegebenen Assets. Der Kontrollbeleg muss das erwartete Verhalten zeigen.",
    "For confirmation, choose two distinct recorded HTTP responses from the same scoped asset. The control must show the expected behaviour.",
    "Pour confirmer, choisissez deux réponses HTTP enregistrées distinctes pour le même actif autorisé. Le contrôle doit montrer le comportement attendu.",
    "Per confermare, scegli due risposte HTTP distinte registrate per la stessa risorsa autorizzata. Il controllo deve mostrare il comportamento atteso.",
    "للتأكيد اختر استجابتين HTTP مسجلتين مختلفتين للأصل نفسه ضمن النطاق. يجب أن يُظهر الضبط السلوك المتوقع."
  ],
  "retestHelp": [
    "Verwenden Sie neue Quelldateien. Für ein eindeutiges Ergebnis müssen Sie Beobachtung und Kontrolle des bestätigten Befunds mit derselben Methode und demselben Ziel wiederholen.",
    "Use fresh source files. A conclusive result requires repeating the confirmed finding’s observation and control against the same targets with the original methods.",
    "Utilisez de nouveaux fichiers. Pour un résultat concluant, répétez l’observation et le contrôle confirmés sur les mêmes cibles avec les mêmes méthodes.",
    "Usa nuovi file sorgente. Un esito conclusivo richiede di ripetere osservazione e controllo del rilievo confermato sugli stessi obiettivi con gli stessi metodi.",
    "استخدم ملفات مصدر جديدة. تتطلب النتيجة الحاسمة تكرار ملاحظة النتيجة المؤكدة وضبطها باستخدام الأساليب والأهداف نفسها."
  ],
  "skip": [
    "Zum Inhalt",
    "Skip to content",
    "Aller au contenu",
    "Vai al contenuto",
    "تخطّ إلى المحتوى"
  ],
  "language": [
    "Sprache",
    "Language",
    "Langue",
    "Lingua",
    "اللغة"
  ],
  "logout": [
    "Abmelden",
    "Sign out",
    "Se déconnecter",
    "Esci",
    "تسجيل الخروج"
  ],
  "login": [
    "Anmelden",
    "Sign in",
    "Se connecter",
    "Accedi",
    "تسجيل الدخول"
  ],
  "username": [
    "Benutzername",
    "Username",
    "Nom d’utilisateur",
    "Nome utente",
    "اسم المستخدم"
  ],
  "password": [
    "Passwort",
    "Password",
    "Mot de passe",
    "Password",
    "كلمة المرور"
  ],
  "bootstrap": [
    "Beim ersten Start erstellt die lokale Einrichtung das Administratorkonto.",
    "On first use, the local setup creates the administrator account.",
    "Au premier lancement, la configuration locale crée le compte administrateur.",
    "Al primo avvio, la configurazione locale crea l’account amministratore.",
    "ينشئ الإعداد المحلي حساب المسؤول عند التشغيل الأول."
  ],
  "teamWorkspace": [
    "Team-Arbeitsbereich",
    "Team workspace",
    "Espace de travail d’équipe",
    "Spazio di lavoro del team",
    "مساحة عمل الفريق"
  ],
  "sections": [
    "Arbeitsbereiche",
    "Workspace sections",
    "Rubriques de travail",
    "Sezioni di lavoro",
    "أقسام العمل"
  ],
  "cases": [
    "Fälle",
    "Cases",
    "Dossiers",
    "Casi",
    "الحالات"
  ],
  "members": [
    "Mitglieder",
    "Members",
    "Membres",
    "Membri",
    "الأعضاء"
  ],
  "audit": [
    "Auditprotokoll",
    "Audit log",
    "Journal d’audit",
    "Registro di audit",
    "سجل التدقيق"
  ],
  "team": [
    "Team",
    "Team",
    "Équipe",
    "Team",
    "الفريق"
  ],
  "refresh": [
    "Aktualisieren",
    "Refresh",
    "Actualiser",
    "Aggiorna",
    "تحديث"
  ],
  "emptyCases": [
    "Für dieses Team ist noch kein Fall erfasst.",
    "This team has no cases yet.",
    "Cette équipe n’a pas encore de dossier.",
    "Non ci sono ancora casi per questo team.",
    "لا توجد حالات مسجلة لهذا الفريق بعد."
  ],
  "newCase": [
    "Fall erfassen",
    "Create case",
    "Créer un dossier",
    "Crea caso",
    "إنشاء حالة"
  ],
  "caseTitle": [
    "Fallbezeichnung",
    "Case title",
    "Titre du dossier",
    "Titolo del caso",
    "عنوان الحالة"
  ],
  "scope": [
    "Freigegebener Prüfumfang",
    "Authorised scope",
    "Périmètre autorisé",
    "Ambito autorizzato",
    "النطاق المصرح به"
  ],
  "assetList": [
    "Freigegebene Assets, eine Host- oder IP-Kennung je Zeile",
    "Authorised assets, one hostname or IP per line",
    "Actifs autorisés, un nom d’hôte ou une IP par ligne",
    "Risorse autorizzate, un nome host o IP per riga",
    "الأصول المصرّح بها، اسم مضيف أو عنوان IP واحد في كل سطر"
  ],
  "create": [
    "Erstellen",
    "Create",
    "Créer",
    "Crea",
    "إنشاء"
  ],
  "case": [
    "Fall",
    "Case",
    "Dossier",
    "Caso",
    "الحالة"
  ],
  "sources": [
    "Belegquellen",
    "Evidence sources",
    "Sources de preuves",
    "Fonti delle prove",
    "مصادر الأدلة"
  ],
  "findings": [
    "Befunde",
    "Findings",
    "Constats",
    "Rilievi",
    "النتائج"
  ],
  "retests": [
    "Nachprüfungen",
    "Retests",
    "Contre-tests",
    "Nuove verifiche",
    "إعادة الاختبار"
  ],
  "importSource": [
    "Belegdatei importieren",
    "Import evidence file",
    "Importer un fichier de preuves",
    "Importa file di prova",
    "استيراد ملف أدلة"
  ],
  "format": [
    "Format",
    "Format",
    "Format",
    "Formato",
    "الصيغة"
  ],
  "exportFile": [
    "Exportdatei",
    "Export file",
    "Fichier exporté",
    "File esportato",
    "ملف التصدير"
  ],
  "importHelp": [
    "Wählen Sie einen bestehenden Export mit höchstens 1 MiB. Die Auswertung erfolgt auf Ihrem Teamserver.",
    "Choose an existing export of up to 1 MiB. Your team server processes the file.",
    "Sélectionnez un export existant de 1 Mio maximum. Votre serveur d’équipe traite le fichier.",
    "Seleziona un’esportazione esistente fino a 1 MiB. Il server del team elabora il file.",
    "اختر ملف تصدير موجوداً بحجم لا يتجاوز 1 ميبيبايت. يعالج خادم فريقك الملف."
  ],
  "import": [
    "Importieren",
    "Import",
    "Importer",
    "Importa",
    "استيراد"
  ],
  "newFinding": [
    "Befund dokumentieren",
    "Document finding",
    "Documenter un constat",
    "Documenta rilievo",
    "توثيق نتيجة"
  ],
  "findingTitle": [
    "Befundtitel",
    "Finding title",
    "Titre du constat",
    "Titolo del rilievo",
    "عنوان النتيجة"
  ],
  "asset": [
    "Asset im Prüfumfang",
    "In-scope asset",
    "Actif dans le périmètre",
    "Risorsa nell’ambito",
    "أصل ضمن النطاق"
  ],
  "expected": [
    "Erwartetes Verhalten",
    "Expected behaviour",
    "Comportement attendu",
    "Comportamento atteso",
    "السلوك المتوقع"
  ],
  "observed": [
    "Beobachtetes Verhalten",
    "Observed behaviour",
    "Comportement observé",
    "Comportamento osservato",
    "السلوك المرصود"
  ],
  "status": [
    "Status",
    "Status",
    "Statut",
    "Stato",
    "الحالة"
  ],
  "hint": [
    "Unbestätigter Hinweis",
    "Unconfirmed observation",
    "Observation non confirmée",
    "Osservazione non confermata",
    "ملاحظة غير مؤكدة"
  ],
  "confirmed": [
    "Bestätigt",
    "Confirmed",
    "Confirmé",
    "Confermato",
    "مؤكّد"
  ],
  "saveFinding": [
    "Befund speichern",
    "Save finding",
    "Enregistrer le constat",
    "Salva rilievo",
    "حفظ النتيجة"
  ],
  "newRetest": [
    "Nachprüfung dokumentieren",
    "Document retest",
    "Documenter un contre-test",
    "Documenta nuova verifica",
    "توثيق إعادة الاختبار"
  ],
  "finding": [
    "Befund",
    "Finding",
    "Constat",
    "Rilievo",
    "النتيجة"
  ],
  "not_retested": [
    "Nicht nachgeprüft",
    "Not retested",
    "Non retesté",
    "Non verificato nuovamente",
    "لم يُعد الاختبار"
  ],
  "inconclusive": [
    "Nicht eindeutig",
    "Inconclusive",
    "Non concluant",
    "Non conclusivo",
    "غير حاسم"
  ],
  "fix_verified": [
    "Behebung bestätigt",
    "Fix verified",
    "Correction vérifiée",
    "Correzione verificata",
    "تم التحقق من الإصلاح"
  ],
  "persists": [
    "Befund besteht weiterhin",
    "Finding persists",
    "Le constat persiste",
    "Il rilievo persiste",
    "النتيجة ما زالت قائمة"
  ],
  "saveRetest": [
    "Nachprüfung speichern",
    "Save retest",
    "Enregistrer le contre-test",
    "Salva nuova verifica",
    "حفظ إعادة الاختبار"
  ],
  "handover": [
    "Signierte Übergabe",
    "Signed handover",
    "Remise signée",
    "Consegna firmata",
    "تسليم موقّع"
  ],
  "outputLanguage": [
    "Berichtssprache",
    "Report language",
    "Langue du rapport",
    "Lingua del rapporto",
    "لغة التقرير"
  ],
  "signDownload": [
    "Signieren und herunterladen",
    "Sign and download",
    "Signer et télécharger",
    "Firma e scarica",
    "توقيع وتنزيل"
  ],
  "verifyTitle": [
    "Signatur prüfen",
    "Verify signature",
    "Vérifier la signature",
    "Verifica firma",
    "التحقق من التوقيع"
  ],
  "verifyHelp": [
    "Der Teamserver prüft die Signatur mit dem zugehörigen Schlüssel aus seiner eigenen Schlüsselhistorie.",
    "The team server verifies the signature with the matching key in its own key history.",
    "Le serveur d’équipe vérifie la signature avec la clé correspondante de son propre historique.",
    "Il server del team verifica la firma con la chiave corrispondente del proprio registro.",
    "يتحقق خادم الفريق من التوقيع باستخدام المفتاح المطابق في سجل مفاتيحه."
  ],
  "trustUnavailable": [
    "Die Schlüsselhistorie ist nicht verfügbar. Aktualisieren Sie die Liste, um es erneut zu versuchen.",
    "Key history is unavailable. Refresh the list to try again.",
    "L’historique des clés est indisponible. Actualisez la liste pour réessayer.",
    "Il registro delle chiavi non è disponibile. Aggiorna l’elenco per riprovare.",
    "سجل المفاتيح غير متاح. حدّث القائمة للمحاولة مجددًا."
  ],
  "trustHistory": [
    "Öffentliche Signierschlüssel",
    "Public signing keys",
    "Clés publiques de signature",
    "Chiavi pubbliche di firma",
    "مفاتيح التوقيع العامة"
  ],
  "trustSelect": [
    "Schlüssel für den Download",
    "Key to download",
    "Clé à télécharger",
    "Chiave da scaricare",
    "المفتاح المراد تنزيله"
  ],
  "trustRetired": [
    "Früherer Schlüssel",
    "Previous key",
    "Ancienne clé",
    "Chiave precedente",
    "مفتاح سابق"
  ],
  "trustPolicy": [
    "Nach {days} Tagen wechselt der Server den Schlüssel bei der nächsten signierten Übergabe.",
    "After {days} days, the server rotates the key the next time it signs a handover.",
    "Après {days} jours, le serveur change de clé lors de la prochaine signature d’un livrable.",
    "Dopo {days} giorni il server cambia chiave alla firma della consegna successiva.",
    "بعد {days} يومًا يبدّل الخادم المفتاح عند توقيع حزمة التسليم التالية."
  ],
  "trustActivated": [
    "Aktiviert",
    "Activated",
    "Activée le",
    "Attivata il",
    "تاريخ التفعيل"
  ],
  "trustRetiredAt": [
    "Abgelöst",
    "Retired",
    "Remplacée le",
    "Sostituita il",
    "تاريخ الاستبدال"
  ],
  "trustDue": [
    "Nächster Wechsel fällig ab",
    "Rotation due from",
    "Renouvellement prévu à partir du",
    "Prossima rotazione a partire dal",
    "موعد استحقاق التبديل التالي"
  ],
  "trustDownloadHelp": [
    "Für die Offline-Prüfung den öffentlichen Schlüssel separat speichern. Den vollständigen SHA-256-Fingerabdruck über einen unabhängigen Kanal bestätigen.",
    "For offline verification, save the public key separately. Confirm the full SHA-256 fingerprint through an independent channel.",
    "Pour la vérification hors ligne, enregistrez la clé publique séparément. Confirmez l’empreinte SHA-256 complète par un canal indépendant.",
    "Per la verifica offline, salva separatamente la chiave pubblica. Conferma l’intera impronta SHA-256 tramite un canale indipendente.",
    "احفظ المفتاح العام في ملف منفصل للتحقق دون اتصال. أكّد بصمة SHA-256 الكاملة عبر قناة مستقلة."
  ],
  "package": [
    "Übergabe (JSON oder ZIP)",
    "Handover (JSON or ZIP)",
    "Livrable (JSON ou ZIP)",
    "Consegna (JSON o ZIP)",
    "ملف التسليم (JSON أو ZIP)"
  ],
  "verify": [
    "Signatur prüfen",
    "Verify signature",
    "Vérifier la signature",
    "Verifica firma",
    "التحقق من التوقيع"
  ],
  "addMember": [
    "Mitglied hinzufügen",
    "Add member",
    "Ajouter un membre",
    "Aggiungi membro",
    "إضافة عضو"
  ],
  "account": [
    "Konto",
    "Account",
    "Compte",
    "Account",
    "الحساب"
  ],
  "newAccount": [
    "Neues Konto erstellen",
    "Create new account",
    "Créer un compte",
    "Crea nuovo account",
    "إنشاء حساب جديد"
  ],
  "existingAccount": [
    "Vorhandenes Konto zuordnen",
    "Add existing account",
    "Associer un compte existant",
    "Associa account esistente",
    "ربط حساب موجود"
  ],
  "initialPassword": [
    "Anfangspasswort",
    "Initial password",
    "Mot de passe initial",
    "Password iniziale",
    "كلمة المرور الأولية"
  ],
  "role": [
    "Rolle",
    "Role",
    "Rôle",
    "Ruolo",
    "الدور"
  ],
  "newTeam": [
    "Weiteres Team erstellen",
    "Create another team",
    "Créer une autre équipe",
    "Crea un altro team",
    "إنشاء فريق آخر"
  ],
  "teamName": [
    "Teamname",
    "Team name",
    "Nom de l’équipe",
    "Nome del team",
    "اسم الفريق"
  ],
  "time": [
    "Zeitpunkt",
    "Time",
    "Heure",
    "Ora",
    "الوقت"
  ],
  "actor": [
    "Konto",
    "Account",
    "Compte",
    "Account",
    "الحساب"
  ],
  "action": [
    "Aktion",
    "Action",
    "Action",
    "Azione",
    "الإجراء"
  ],
  "resource": [
    "Ressource",
    "Resource",
    "Ressource",
    "Risorsa",
    "المورد"
  ],
  "result": [
    "Ergebnis",
    "Result",
    "Résultat",
    "Esito",
    "النتيجة"
  ],
  "admin": [
    "Administrator",
    "Administrator",
    "Administrateur",
    "Amministratore",
    "مسؤول"
  ],
  "lead_pentester": [
    "Leitender Pentester",
    "Lead pentester",
    "Responsable des tests",
    "Responsabile dei test",
    "مسؤول فريق الاختبار"
  ],
  "pentester": [
    "Pentester",
    "Pentester",
    "Pentester",
    "Pentester",
    "مختبر أمني"
  ],
  "reviewer": [
    "Prüfer",
    "Reviewer",
    "Réviseur",
    "Revisore",
    "مراجع"
  ],
  "read_only": [
    "Lesezugriff",
    "Read-only",
    "Lecture seule",
    "Sola lettura",
    "للقراءة فقط"
  ],
  "choose": [
    "Auswählen",
    "Select",
    "Sélectionner",
    "Seleziona",
    "اختر"
  ],
  "evidence": [
    "Belegquelle",
    "Evidence source",
    "Source de preuve",
    "Fonte della prova",
    "مصدر الدليل"
  ],
  "control": [
    "Kontrollbeleg",
    "Control evidence",
    "Preuve de contrôle",
    "Prova di controllo",
    "دليل الضبط"
  ],
  "record": [
    "Datensatz",
    "Source record",
    "Enregistrement source",
    "Record di origine",
    "سجل المصدر"
  ],
  "controlExpected": [
    "Erwartetes Kontrollergebnis",
    "Expected control outcome",
    "Résultat de contrôle attendu",
    "Esito di controllo atteso",
    "نتيجة الضبط المتوقعة"
  ],
  "controlObserved": [
    "Beobachtetes Kontrollergebnis",
    "Observed control outcome",
    "Résultat de contrôle observé",
    "Esito di controllo osservato",
    "نتيجة الضبط المرصودة"
  ],
  "records": [
    "Datensätze",
    "Records",
    "Enregistrements",
    "Record",
    "السجلات"
  ],
  "emptyRecords": [
    "Keine Einträge vorhanden.",
    "No entries yet.",
    "Aucune entrée pour le moment.",
    "Nessuna voce presente.",
    "لا توجد سجلات بعد."
  ],
  "showRecords": [
    "Datensätze anzeigen",
    "View records",
    "Afficher les enregistrements",
    "Mostra record",
    "عرض السجلات"
  ],
  "fingerprint": [
    "Schlüssel-Fingerabdruck",
    "Key fingerprint",
    "Empreinte de la clé",
    "Impronta della chiave",
    "بصمة المفتاح"
  ],
  "active": [
    "Aktiv",
    "Active",
    "Actif",
    "Attivo",
    "نشط"
  ],
  "inactive": [
    "Inaktiv",
    "Inactive",
    "Inactif",
    "Inattivo",
    "غير نشط"
  ],
  "saveRole": [
    "Rolle speichern",
    "Save role",
    "Enregistrer le rôle",
    "Salva ruolo",
    "حفظ الدور"
  ],
  "removeMember": [
    "Zugriff entziehen",
    "Revoke access",
    "Retirer l’accès",
    "Revoca accesso",
    "إلغاء الوصول"
  ],
  "confirmRemove": [
    "Teamzugriff für dieses Konto entziehen?",
    "Revoke this account’s access to the team?",
    "Retirer l’accès de ce compte à l’équipe ?",
    "Revocare l’accesso di questo account al team?",
    "هل تريد إلغاء وصول هذا الحساب إلى الفريق؟"
  ],
  "success": [
    "Gespeichert.",
    "Saved.",
    "Enregistré.",
    "Salvato.",
    "تم الحفظ."
  ],
  "valid": [
    "Signatur gültig.",
    "Signature valid.",
    "Signature valide.",
    "Firma valida.",
    "التوقيع صالح."
  ],
  "invalid": [
    "Signaturprüfung fehlgeschlagen.",
    "Signature verification failed.",
    "Échec de la vérification de la signature.",
    "Verifica della firma non riuscita.",
    "فشل التحقق من التوقيع."
  ],
  "badFile": [
    "Wählen Sie eine gültige Datei innerhalb des Grössenlimits.",
    "Choose a valid file within the size limit.",
    "Sélectionnez un fichier valide respectant la taille limite.",
    "Seleziona un file valido entro il limite di dimensione.",
    "اختر ملفاً صالحاً ضمن حد الحجم."
  ],
  "badJson": [
    "Die Datei enthält kein gültiges JSON.",
    "The file does not contain valid JSON.",
    "Le fichier ne contient pas de JSON valide.",
    "Il file non contiene JSON valido.",
    "لا يحتوي الملف على JSON صالح."
  ],
  "signed": [
    "Signiertes Paket zum Download bereitgestellt.",
    "Signed package ready to download.",
    "Paquet signé prêt au téléchargement.",
    "Pacchetto firmato pronto per il download.",
    "الحزمة الموقّعة جاهزة للتنزيل."
  ],
  "unauth": [
    "Anmeldung erforderlich. Prüfen Sie Benutzername und Passwort.",
    "Sign-in required. Check your username and password.",
    "Connexion requise. Vérifiez votre nom d’utilisateur et votre mot de passe.",
    "Accesso richiesto. Controlla nome utente e password.",
    "يلزم تسجيل الدخول. تحقّق من اسم المستخدم وكلمة المرور."
  ],
  "denied": [
    "Für diese Aktion fehlt die Berechtigung.",
    "You do not have permission for this action.",
    "Vous n’avez pas l’autorisation requise.",
    "Non disponi dei permessi per questa azione.",
    "ليس لديك إذن لهذا الإجراء."
  ],
  "conflict": [
    "Die Änderung steht im Konflikt mit dem aktuellen Datenstand.",
    "This change conflicts with the current data.",
    "Cette modification entre en conflit avec les données actuelles.",
    "La modifica è in conflitto con i dati correnti.",
    "يتعارض التغيير مع البيانات الحالية."
  ],
  "requestError": [
    "Die Anfrage wurde abgewiesen.",
    "The request was rejected.",
    "La demande a été rejetée.",
    "La richiesta è stata rifiutata.",
    "رُفض الطلب."
  ],
  "networkError": [
    "Der Teamserver ist nicht erreichbar.",
    "The team server is unreachable.",
    "Le serveur d’équipe est inaccessible.",
    "Il server del team non è raggiungibile.",
    "تعذّر الاتصال بخادم الفريق."
  ],
  "signInAgain": [
    "Ihre Sitzung ist abgelaufen. Melden Sie sich erneut an.",
    "Your session expired. Sign in again.",
    "Votre session a expiré. Reconnectez-vous.",
    "La sessione è scaduta. Accedi di nuovo.",
    "انتهت صلاحية الجلسة. سجّل الدخول مجدداً."
  ],
  "noTeam": [
    "Kein Team zugeordnet",
    "No assigned team",
    "Aucune équipe attribuée",
    "Nessun team assegnato",
    "لا يوجد فريق معيّن"
  ],
  "emptyAssets": [
    "Erfassen Sie 1 bis 32 freigegebene Asset-Kennungen.",
    "Enter 1 to 32 authorised asset identifiers.",
    "Saisissez de 1 à 32 identifiants d’actifs autorisés.",
    "Inserisci da 1 a 32 identificatori di risorse autorizzate.",
    "أدخل من 1 إلى 32 معرّف أصل مصرّح به."
  ],
  "originalFile": [
    "Originaldatei sichern",
    "Save original file",
    "Enregistrer le fichier original",
    "Salva file originale",
    "حفظ الملف الأصلي"
  ],
  "saveKey": [
    "Öffentlichen Schlüssel sichern",
    "Save public key",
    "Enregistrer la clé publique",
    "Salva chiave pubblica",
    "حفظ المفتاح العام"
  ],
  "digestMismatch": [
    "Der Fingerabdruck der Originaldatei stimmt nicht überein.",
    "The original file fingerprint does not match.",
    "L’empreinte du fichier original ne correspond pas.",
    "L’impronta del file originale non corrisponde.",
    "بصمة الملف الأصلي غير متطابقة."
  ],
  "currentPassword": [
    "Aktuelles Passwort",
    "Current password",
    "Mot de passe actuel",
    "Password attuale",
    "كلمة المرور الحالية"
  ],
  "newPassword": [
    "Neues Passwort (mindestens 12 Zeichen)",
    "New password (at least 12 characters)",
    "Nouveau mot de passe (12 caractères minimum)",
    "Nuova password (almeno 12 caratteri)",
    "كلمة المرور الجديدة (12 محرفاً على الأقل)"
  ],
  "changePassword": [
    "Passwort ändern",
    "Change password",
    "Modifier le mot de passe",
    "Cambia password",
    "تغيير كلمة المرور"
  ],
  "passwordChanged": [
    "Passwort geändert. Melden Sie sich mit dem neuen Passwort an.",
    "Password changed. Sign in with your new password.",
    "Mot de passe modifié. Connectez-vous avec le nouveau mot de passe.",
    "Password modificata. Accedi con la nuova password.",
    "تغيّرت كلمة المرور. سجّل الدخول بكلمة المرور الجديدة."
  ],
  "passwordLength": [
    "Das Passwort muss 12 bis 256 Zeichen enthalten.",
    "The password must contain 12 to 256 characters.",
    "Le mot de passe doit comporter de 12 à 256 caractères.",
    "La password deve contenere da 12 a 256 caratteri.",
    "يجب أن تتضمن كلمة المرور من 12 إلى 256 محرفاً."
  ],
  "lastAdmin": [
    "Das Team benötigt mindestens ein aktives Administratorkonto.",
    "The team needs at least one active administrator.",
    "L’équipe doit conserver un administrateur actif.",
    "Il team richiede almeno un amministratore attivo.",
    "يحتاج الفريق إلى مسؤول نشط واحد على الأقل."
  ],
  "existingMember": [
    "Das Konto besteht bereits. Wählen Sie «Vorhandenes Konto zuordnen».",
    "The account already exists. Choose “Add existing account”.",
    "Ce compte existe déjà. Choisissez « Associer un compte existant ».",
    "L’account esiste già. Seleziona «Associa account esistente».",
    "الحساب موجود مسبقاً. اختر ربط حساب موجود."
  ],
  "alreadyMember": [
    "Das Konto ist bereits Mitglied dieses Teams.",
    "This account is already a team member.",
    "Ce compte est déjà membre de l’équipe.",
    "Questo account è già membro del team.",
    "هذا الحساب عضو في الفريق بالفعل."
  ],
  "rateLimited": [
    "Zu viele Anmeldeversuche. Versuchen Sie es später erneut.",
    "Too many sign-in attempts. Try again later.",
    "Trop de tentatives de connexion. Réessayez plus tard.",
    "Troppi tentativi di accesso. Riprova più tardi.",
    "محاولات تسجيل دخول كثيرة. حاول مجدداً لاحقاً."
  ],
  "controlMismatch": [
    "Das beobachtete Kontrollergebnis muss dem erwarteten Kontrollergebnis entsprechen.",
    "The observed control outcome must match the expected one.",
    "Le résultat du contrôle doit correspondre au résultat attendu.",
    "L’esito osservato del controllo deve corrispondere a quello atteso.",
    "يجب أن تتوافق نتيجة الضبط المرصودة مع النتيجة المتوقعة."
  ],
  "retestBaseline": [
    "Ein eindeutiger Retest benötigt einen bestätigten Ausgangsbefund.",
    "A conclusive retest requires a confirmed baseline finding.",
    "Un contre-test concluant nécessite un constat initial confirmé.",
    "Una nuova verifica conclusiva richiede un rilievo iniziale confermato.",
    "تتطلب إعادة الاختبار الحاسمة نتيجة أولية مؤكدة."
  ],
  "retestMatch": [
    "Das beobachtete Ergebnis entspricht dem gewählten Reteststatus nicht.",
    "The observation does not match the selected retest outcome.",
    "L’observation ne correspond pas au statut choisi du contre-test.",
    "L’osservazione non corrisponde all’esito scelto per la nuova verifica.",
    "لا تتوافق الملاحظة مع نتيجة إعادة الاختبار المحددة."
  ],
  "outputFormat": [
    "Dateiformat",
    "File format",
    "Format du fichier",
    "Formato del file",
    "تنسيق الملف"
  ],
  "documentHelp": [
    "HTML und PDF werden mit einem signierten Nachweis in einer ZIP-Datei geliefert. Zur Prüfung hier das vollständige ZIP öffnen.",
    "HTML and PDF are delivered in a ZIP with a signed proof. Open the whole ZIP here to verify it.",
    "Les formats HTML et PDF sont livrés dans une archive ZIP avec une preuve signée. Ouvrez cette archive ici pour la vérifier.",
    "I file HTML e PDF sono forniti in un archivio ZIP con una prova firmata. Aprite qui lo ZIP per verificarlo.",
    "تُسلّم ملفات HTML وPDF داخل أرشيف ZIP مع إثبات موقّع. افتحوا الأرشيف كاملاً هنا للتحقّق منه."
  ]
};
