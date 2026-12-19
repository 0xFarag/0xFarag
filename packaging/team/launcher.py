# © Nasser Aldin Farag (0xFarag). All rights reserved.
"""Desktop entry point. Keep the service private to the loopback interface."""
import argparse
import locale
import secrets
import sys
import tempfile
import threading
import urllib.request
import webbrowser
from pathlib import Path

from team.server import ApiError, bootstrap, email_identity, make_server, needs_bootstrap


def proof_self_test(db, location):
    """Run the new evidence workflow from the installed executable or package."""
    from team.proof_engine import DEPENDENCIES, evaluate, lab_after_source, lab_source, make_scope, record_retest
    from team.proof_packages import key_history, sign_package, verify_package

    intended = dict.fromkeys(DEPENDENCIES, True)
    scope = make_scope(["lab.authz.local"], "Isolated packaging fixture", 7)
    report = evaluate(scope, [lab_source()], intended)
    selected = [row["id"] for row in report["findings"][:3]]
    after = lab_after_source()
    record_retest(report, selected, after, intended)
    workspace = db.execute("SELECT id FROM teams LIMIT 1").fetchone()[0]
    archive = sign_package(db, location, workspace, report, "de")
    pinned = key_history(db, location, workspace)["keys"][0]["jwk"]
    verified = verify_package(archive, pinned, workspace)
    if [row["status"] for row in verified["retests"]] != ["resolved_check"] * 3 + ["not_retested"]:
        raise RuntimeError("Packaged Studio lost the source-bound selection")
    altered = bytearray(archive)
    altered[len(altered) // 2] ^= 1
    try:
        verify_package(bytes(altered), pinned, workspace)
    except ValueError:
        return
    raise RuntimeError("Packaged verifier accepted a modified archive")


def self_test():
    """Exercise the packaged app, SQLite, the bundled web UI and cryptography."""
    from contextlib import closing
    from team.evidence import signer
    from team.server import connect, dispatch
    from team.report_pdf import smoke_pdf
    document = smoke_pdf()
    if not document.startswith(b'%PDF-') or b'%%EOF' not in document[-32:]:
        raise RuntimeError('Packaged PDF renderer did not produce a complete document')
    with tempfile.TemporaryDirectory() as temp:
        location = Path(temp)
        assert needs_bootstrap(location)
        password = secrets.token_urlsafe(32)
        bootstrap(location, 'packaging-admin@example.test', password)
        account,token=dispatch(location, 'POST', '/api/login',
                               {'email':'packaging-admin@example.test','password':password})
        team = account['teams'][0]
        if team.get('legacyCases') is not False: raise ValueError('Unsafe first-run workspace mode')
        route='/api/teams/'+team['id']+'/proof'
        auth={'token':token,'csrf':account['csrf']}
        run=dispatch(location,'POST',route,{'mode':'lab'},**auth)[0]['run']
        if len(run['sources'][0]['observations'])!=4: raise ValueError('Bundled proof engine failed')
        message = b'AuthzLedger packaging self-test'
        with closing(connect(location)) as db, db:
            proof_self_test(db, location)
            key, first = signer(db, location)
            signature = key.sign(message)
        with closing(connect(location)) as db, db:
            reopened, current = signer(db, location)
            reopened.public_key().verify(signature, message)
            if current != first:
                raise ValueError('Packaged workspace did not retain its signing key')
        server = make_server(location, host='127.0.0.1', port=0)
        worker = threading.Thread(target=server.serve_forever, daemon=True)
        worker.start()
        try:
            url = f'http://127.0.0.1:{server.server_address[1]}/'
            with urllib.request.urlopen(url, timeout=10) as response:
                if response.status != 200 or b'AuthzLedger' not in response.read():
                    raise ValueError('Bundled workspace UI unavailable')
        finally:
            server.shutdown()
            server.server_close()
            worker.join(5)


LANGUAGES = {'de': 'Deutsch', 'en': 'English', 'fr': 'Français', 'it': 'Italiano', 'ar': 'العربية'}
DESKTOP_TEXT = {
    "guides": ["Anleitungen", "Guides", "Guides", "Guide", "الأدلة"],
    "licence": ["Lizenz und Drittanbieterhinweise", "Licence and third-party notices", "Licence et avis de tiers", "Licenza e avvisi di terzi", "الرخصة وإشعارات الأطراف الثالثة"],
    "tagline": [
        "Privater Arbeitsbereich auf diesem Gerät",
        "Private workspace on this device",
        "Espace de travail privé sur cet appareil",
        "Spazio di lavoro privato su questo dispositivo",
        "مساحة العمل الخاصة على هذا الجهاز"
    ],
    "setup": [
        "Ersteinrichtung",
        "Initial setup",
        "Première configuration",
        "Configurazione iniziale",
        "الإعداد الأولي"
    ],
    "user": [
        "E-Mail-Adresse für das erste Administratorkonto",
        "Email address of the first administrator",
        "Adresse e-mail du premier compte administrateur",
        "Indirizzo e-mail del primo amministratore",
        "البريد الإلكتروني لحساب المسؤول الأول"
    ],
    "pass": [
        "Neues Administratorpasswort (12–256 Zeichen)",
        "New administrator password (12–256 characters)",
        "Nouveau mot de passe administrateur (12 à 256 caractères)",
        "Nuova password amministratore (12–256 caratteri)",
        "كلمة مرور المسؤول الجديدة (12–256 محرفاً)"
    ],
    "confirm": [
        "Passwort zur Bestätigung erneut eingeben",
        "Re-enter the password to confirm",
        "Saisissez à nouveau le mot de passe",
        "Confermate la password",
        "أعيدوا إدخال كلمة المرور للتأكيد"
    ],
    "mismatch": [
        "Die beiden Passwörter stimmen nicht überein.",
        "The passwords do not match.",
        "Les mots de passe ne correspondent pas.",
        "Le password non coincidono.",
        "كلمتا المرور غير متطابقتين."
    ],
    "invalid_email": [
        "Geben Sie eine gültige E-Mail-Adresse ein, etwa name@firma.ch.",
        "Enter a valid email address, such as name@example.com.",
        "Saisissez une adresse e-mail valide, par exemple nom@entreprise.ch.",
        "Inserite un indirizzo e-mail valido, per esempio nome@azienda.ch.",
        "أدخل عنوان بريد إلكتروني صالحًا مثل name@example.com."
    ],
    "invalid_password_length": [
        "Das Passwort muss zwischen 12 und 256 Zeichen enthalten.",
        "The password must be 12–256 characters long.",
        "Le mot de passe doit comporter de 12 à 256 caractères.",
        "La password deve contenere da 12 a 256 caratteri.",
        "يجب أن تتكوّن كلمة المرور من 12 إلى 256 محرفاً."
    ],
    "running": [
        "Der lokale Dienst läuft. Lassen Sie dieses Fenster während der Arbeit geöffnet.",
        "The local service is running. Keep this window open while you work.",
        "Le service local est actif. Gardez cette fenêtre ouverte pendant votre travail.",
        "Il servizio locale è attivo. Tenete aperta questa finestra durante il lavoro.",
        "الخدمة المحلية قيد التشغيل. أبقوا هذه النافذة مفتوحة أثناء العمل."
    ],
    "open": [
        "Arbeitsbereich im Browser öffnen",
        "Open workspace in browser",
        "Ouvrir l’espace dans le navigateur",
        "Apri l’area di lavoro nel browser",
        "فتح مساحة العمل في المتصفح"
    ],
    "next": [
        "Weiter",
        "Continue",
        "Continuer",
        "Continua",
        "متابعة"
    ]
}

def legal_files():
    installed = Path(__file__).resolve().parent / 'legal'
    if installed.is_dir():
        return {p.relative_to(installed).as_posix(): p for p in sorted(installed.rglob('*')) if p.is_file()}
    source_root = Path(__file__).resolve().parents[2]
    return {p.name: p for p in (source_root / 'LICENSE', source_root / 'NOTICE.txt',
                                source_root / 'packaging/team/THIRD-PARTY.md') if p.is_file()}


GUIDES = ('Proof-Studio-Betrieb.md', 'Team-Login-RBAC.md', 'Burp-Export.md', 'ZAP-API-Scan-Import.md', 'Key-Rotation.md')


def guide_files():
    entry = Path(__file__).resolve()
    if getattr(sys, 'frozen', False):
        directory = entry.parent / 'docs'
    elif (entry.parents[2] / 'packaging/team/VERSION').is_file():
        directory = entry.parents[2] / 'docs'
    else:
        directory = Path('/usr/share/doc/authzledger-team')
    guides = {name: directory / name for name in GUIDES}
    source_readme = directory.parent / 'integrations/burp/README.md'
    if not guides['Burp-Export.md'].is_file() and source_readme.is_file():
        guides['Burp-Export.md'] = source_readme
    return {name: path for name, path in guides.items() if path.is_file()}


DESKTOP_TEXT.update({
    'profile': ['Separates Testprofil', 'Isolated test profile', 'Profil de test distinct',
                'Profilo di test separato', 'ملف اختبار منفصل'],
    'custom': ['Eigenes Datenverzeichnis', 'Custom data folder', 'Dossier personnalisé',
               'Cartella personalizzata', 'مجلد بيانات مخصص'],
    'create': ['Konto erstellen und starten', 'Create account and start',
               'Créer le compte et démarrer', 'Crea account e avvia', 'إنشاء حساب والبدء'],
    'ready': ['Arbeitsbereich bereit', 'Workspace ready', 'Espace de travail prêt',
              'Area di lavoro pronta', 'مساحة العمل جاهزة'],
    'local': ['Lokale Adresse', 'Local address', 'Adresse locale', 'Indirizzo locale', 'العنوان المحلي'],
    'stop': ['Dienst beenden', 'Stop service', 'Arrêter le service',
             'Arresta servizio', 'إيقاف الخدمة'],
    'browser': ['Öffnen Sie die lokale Adresse in Ihrem Browser.', 'Open the local address in your browser.',
                'Ouvrez l’adresse locale dans votre navigateur.', 'Apri l’indirizzo locale nel browser.',
                'افتح العنوان المحلي في المتصفح.'],
    'start': ['Dienst wird gestartet …', 'Starting service …', 'Démarrage du service …',
              'Avvio del servizio …', 'جارٍ بدء الخدمة …'],
})

TEST_HOME = Path.home() / '.authzledger-team-test-1507'
BG, PANEL, FIELD = '#080f1c', '#101d30', '#091423'
TEXT, MUTED, BORDER = '#f1f6ff', '#b1c2d9', '#2c405e'
TEAL, GOLD, ERROR = '#58e9d9', '#ebb962', '#ff9e9e'


# Fixed visual forms for Tk 8.6 on X11, which has no Arabic shaping.
# Generated from the static translations above with FriBidi. Never used for input.
AR_X11 = {
    'name': 'ﺔﻴﺑﺮﻌﻟﺍ',
    'guides': 'ﺔﻟﺩﻷﺍ',
    'licence': 'ﺔﺜﻟﺎﺜﻟﺍ ﻑﺍﺮﻃﻷﺍ ﺕﺍﺭﺎﻌﺷﺇﻭ ﺔﺼﺧﺮﻟﺍ',
    'tagline': 'ﺯﺎﻬﺠﻟﺍ ﺍﺬﻫ ﻰﻠﻋ ﺔﺻﺎﺨﻟﺍ ﻞﻤﻌﻟﺍ ﺔﺣﺎﺴﻣ',
    'setup': 'ﻲﻟﻭﻷﺍ ﺩﺍﺪﻋﻹﺍ',
    'user': 'ﻝﻭﻷﺍ ﻝﻭﺆﺴﻤﻟﺍ ﺏﺎﺴﺤﻟ ﻲﻧﻭﺮﺘﻜﻟﻹﺍ ﺪﻳﺮﺒﻟﺍ',
    'pass': '(ﺎًﻓﺮﺤﻣ 256 ﻰﻟﺇ 12 ﻦﻣ) ﺓﺪﻳﺪﺠﻟﺍ ﻝﻭﺆﺴﻤﻟﺍ ﺭﻭﺮﻣ ﺔﻤﻠﻛ',
    'confirm': 'ﺪﻴﻛﺄﺘﻠﻟ ﺭﻭﺮﻤﻟﺍ ﺔﻤﻠﻛ ﻝﺎﺧﺩﺇ ﺍﻭﺪﻴﻋﺃ',
    'mismatch': '.ﻦﻴﺘﻘﺑﺎﻄﺘﻣ ﺮﻴﻏ ﺭﻭﺮﻤﻟﺍ ﺎﺘﻤﻠﻛ',
    'invalid_email': 'ﺎﺤًﻟﺎﺻ ﻲﻧﻭﺮﺘﻜﻟﺇ ﺪﻳﺮﺑ ﻥﺍﻮﻨﻋ ﻞﺧﺩﺃ\n.name@example.com ﻞﺜﻣ',
    'invalid_password_length': '.ﺎًﻓﺮﺤﻣ 256 ﻰﻟﺇ 12 ﻦﻣ ﺭﻭﺮﻤﻟﺍ ﺔﻤﻠﻛ ﻥﻮّﻜﺘﺗ ﻥﺃ ﺐﺠﻳ',
    'running': '.ﻞﻴﻐﺸﺘﻟﺍ ﺪﻴﻗ ﺔﻴﻠﺤﻤﻟﺍ ﺔﻣﺪﺨﻟﺍ\n.ﻞﻤﻌﻟﺍ ءﺎﻨﺛﺃ ﺔﺣﻮﺘﻔﻣ ﺓﺬﻓﺎﻨﻟﺍ ﻩﺬﻫ ﺍﻮﻘﺑﺃ',
    'open': 'ﺢﻔﺼﺘﻤﻟﺍ ﻲﻓ ﻞﻤﻌﻟﺍ ﺔﺣﺎﺴﻣ ﺢﺘﻓ',
    'next': 'ﺔﻌﺑﺎﺘﻣ',
    'profile': 'ﻞﺼﻔﻨﻣ ﺭﺎﺒﺘﺧﺍ ﻒﻠﻣ',
    'custom': 'ﺺﺼﺨﻣ ﺕﺎﻧﺎﻴﺑ ﺪﻠﺠﻣ',
    'create': 'ءﺪﺒﻟﺍﻭ ﺏﺎﺴﺣ ءﺎﺸﻧﺇ',
    'ready': 'ﺓﺰﻫﺎﺟ ﻞﻤﻌﻟﺍ ﺔﺣﺎﺴﻣ',
    'local': 'ﻲﻠﺤﻤﻟﺍ ﻥﺍﻮﻨﻌﻟﺍ',
    'stop': 'ﺔﻣﺪﺨﻟﺍ ﻑﺎﻘﻳﺇ',
    'browser': '.ﺢﻔﺼﺘﻤﻟﺍ ﻲﻓ ﻲﻠﺤﻤﻟﺍ ﻥﺍﻮﻨﻌﻟﺍ ﺢﺘﻓﺍ',
    'start': '… ﺔﻣﺪﺨﻟﺍ ءﺪﺑ ﺭٍﺎﺟ',
}


def desktop_scaling():
    """Use system DPI on Windows before Tk creates its first native window."""
    if sys.platform == 'win32':
        import ctypes
        try:
            ctypes.windll.user32.SetProcessDPIAware()
            ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID('AuthzLedger.Team.Test.1507')
        except (AttributeError, OSError):
            pass


def show_documents(root, files, title):
    import tkinter as tk
    from tkinter import ttk
    view = tk.Toplevel(root, bg=BG)
    view.title('AuthzLedger Team · ' + title)
    sw, sh = view.winfo_screenwidth(), view.winfo_screenheight()
    view.geometry(f'{min(870, sw - 50)}x{min(675, sh - 95)}')
    frame = tk.Frame(view, bg=BG)
    frame.pack(expand=True, fill='both', padx=18, pady=18)
    pick = ttk.Combobox(frame, state='readonly', values=list(files), width=45)
    pick.pack(fill='x', pady=(0, 12))
    body = tk.Text(frame, wrap='word', width=60, height=15, font='TkTextFont',
                   bg=PANEL, fg=TEXT, padx=14, pady=12, spacing3=4,
                   selectbackground=TEAL, selectforeground=BG,
                   relief='flat', highlightcolor=TEAL, highlightbackground=BORDER, highlightthickness=1)
    body.pack(side='left', fill='both', expand=True)
    scroll = ttk.Scrollbar(frame, orient='vertical', command=body.yview)
    scroll.pack(side='right', fill='y')
    body.configure(yscrollcommand=scroll.set)

    def read_file(_event=None):
        body.configure(state='normal')
        body.delete('1.0', 'end')
        body.insert('end', files[pick.get()].read_text(encoding='utf-8', errors='replace'))
        body.configure(state='disabled')
        body.yview_moveto(0)
    pick.bind('<<ComboboxSelected>>', read_file)
    view.bind('<Escape>', lambda _: view.destroy())
    pick.current(0)
    read_file()
    pick.focus_set()


def setup_admin(directory, root, language, tr):
    """Legacy dialog helper for integrations. Desktop.setup() uses a single form."""
    from tkinter import messagebox, simpledialog
    address = None
    while address is None:
        entry = simpledialog.askstring(tr('setup'), tr('user'), parent=root)
        if entry is None:
            return False
        try:
            address = email_identity(entry.strip())
        except ApiError:
            messagebox.showerror('AuthzLedger Team', tr('invalid_email'), parent=root)
    while True:
        password = simpledialog.askstring(tr('setup'), tr('pass'), show='*', parent=root)
        if password is None:
            return False
        if not 12 <= len(password) <= 256:
            messagebox.showerror('AuthzLedger Team', tr('invalid_password_length'), parent=root)
            continue
        confirm = simpledialog.askstring(tr('setup'), tr('confirm'), show='*', parent=root)
        if confirm is None:
            return False
        if password != confirm:
            messagebox.showerror('AuthzLedger Team', tr('mismatch'), parent=root)
            continue
        bootstrap(directory, address, password, locale=language)
        return True


class Desktop:
    """Keep the initial settings, local service and help in one native window."""

    def __init__(self, root, directory):
        import tkinter as tk
        from tkinter import ttk
        from team.server import STATIC
        self.root, self.directory = root, directory
        self.language = (locale.getlocale()[0] or 'de').lower().split('_')[0]
        self.language = {'german':'de', 'english':'en', 'french':'fr', 'italian':'it',
                         'arabic':'ar'}.get(self.language, self.language)
        self.arabic_x11 = root.tk.call('tk', 'windowingsystem') == 'x11' and tk.TkVersion <= 8.6
        self.names = dict(LANGUAGES)
        if self.arabic_x11:
            self.names['ar'] = AR_X11['name']
        if self.language not in LANGUAGES:
            self.language = 'de'
        self.labels, self.entries = [], {}
        self.error_key = None
        self.url = None
        root.title('AuthzLedger Team  ·  Test 1.5.0.7')
        root.configure(bg=BG)
        self.scale = max(0.85, root.winfo_fpixels('1i') / 96)
        self.font = ('Segoe UI' if sys.platform == 'win32' else 'DejaVu Sans')
        self.mono = ('Consolas' if sys.platform == 'win32' else 'DejaVu Sans Mono')
        self.icon = tk.PhotoImage(master=root, file=str(STATIC / 'logo.png'))
        root.iconphoto(True, self.icon)
        self.mark = self.icon.subsample(max(1, round(self.icon.width() / self.px(44))))
        style = ttk.Style(root)
        style.theme_use('clam')
        style.configure('TCombobox', fieldbackground=PANEL, foreground=TEXT, background=PANEL,
                        darkcolor=PANEL, lightcolor=PANEL, arrowcolor=TEAL,
                        bordercolor=BORDER, padding=self.px(6))
        style.map('TCombobox', fieldbackground=[('readonly', PANEL)],
                  foreground=[('readonly', TEXT)], bordercolor=[('focus', TEAL)],
                  selectbackground=[('readonly', PANEL)], selectforeground=[('readonly', TEXT)])
        style.configure('Vertical.TScrollbar', troughcolor=BG, background=BORDER,
                        bordercolor=BG, arrowcolor=TEXT, darkcolor=BG, lightcolor=BORDER)
        root.option_add('*TCombobox*Listbox.background', PANEL)
        root.option_add('*TCombobox*Listbox.foreground', TEXT)
        root.option_add('*TCombobox*Listbox.selectBackground', TEAL)
        root.option_add('*TCombobox*Listbox.selectForeground', BG)

        # Scroll when the desktop is small or the system uses large fonts.
        root.grid_rowconfigure(0, weight=1)
        root.grid_columnconfigure(0, weight=1)
        self.canvas = tk.Canvas(root, bg=BG, bd=0, highlightthickness=0, takefocus=0)
        self.canvas.grid(row=0, column=0, sticky='nsew')
        self.scroll = ttk.Scrollbar(root, orient='vertical', command=self.canvas.yview)
        self.canvas.configure(yscrollcommand=self.scroll.set)
        self.page = tk.Frame(self.canvas, bg=BG)
        self.frame_id = self.canvas.create_window(0, 0, anchor='nw', window=self.page)
        self.canvas.bind('<Configure>', self.resize)
        self.page.bind('<Configure>', self.fit)
        root.bind('<FocusIn>', self.keep_visible, add='+')
        root.bind('<MouseWheel>', self.wheel)
        root.bind('<Button-4>', self.wheel)
        root.bind('<Button-5>', self.wheel)
        root.bind('<Next>', lambda _: self.canvas.yview_scroll(1, 'pages'))
        root.bind('<Prior>', lambda _: self.canvas.yview_scroll(-1, 'pages'))
        self.pad = self.px(24)
        header = tk.Frame(self.page, bg=BG)
        header.pack(fill='x', padx=self.pad, pady=(self.px(18), self.px(16)))
        self.locale = ttk.Combobox(header, state='readonly', values=list(self.names.values()),
                                   width=11, font=(self.font, 10))
        self.locale.set(self.names[self.language])
        self.locale.pack(side='right')
        self.locale.bind('<<ComboboxSelected>>', self.set_language)
        self.locale.bind('<MouseWheel>', lambda _: 'break')
        tk.Label(header, image=self.mark, bg=BG, bd=0, padx=0, pady=0).pack(side='left')
        tk.Label(header, text='AuthzLedger', bg=BG, fg=TEXT, font=(self.font, 15, 'bold')).pack(
            side='left', padx=(self.px(9), self.px(5)))
        tk.Label(header, text='TEAM', bg=BG, fg=GOLD, font=(self.mono, 10, 'bold')).pack(side='left')

        outer = tk.Frame(self.page, bg=PANEL, highlightthickness=1, highlightbackground=BORDER)
        outer.pack(fill='x', padx=self.pad)
        self.accent = tk.Frame(outer, height=self.px(2), bg=GOLD)
        self.accent.pack(fill='x')
        self.content = tk.Frame(outer, bg=PANEL)
        self.content.pack(fill='x', padx=self.pad, pady=self.px(18))
        self.heading = self.label(self.content, 'setup', TEXT, 19, bold=True)
        self.subtitle = self.label(self.content, 'tagline', MUTED, 10)
        self.form = tk.Frame(self.content, bg=PANEL)
        self.form.pack(fill='x', pady=(self.px(6), 0))
        self.notice = tk.Label(self.content, text='', bg=PANEL, fg=ERROR, font=(self.font, 10),
                               justify='left', anchor='w', bd=0)
        self.notice.bind('<Configure>', lambda event: self.notice.configure(wraplength=max(80,event.width - 6)))
        self.primary = self.button(self.content, 'create', self.submit, True)
        self.primary.pack(fill='x', pady=(self.px(16), 0))
        footer = tk.Frame(self.page, bg=BG)
        footer.pack(fill='x', padx=self.pad, pady=(self.px(15), self.px(18)))
        self.label(footer, 'profile' if directory == TEST_HOME else 'custom', MUTED, 9)
        tk.Label(footer, bg=BG, fg=GOLD, text='TEST  1.5.0.7', font=(self.mono, 9, 'bold'),
                 bd=0, padx=0, pady=0).place(relx=1, rely=.5, anchor='e')

    def px(self, val):
        return round(val * self.scale)

    def tr(self, key):
        if self.language == 'ar' and self.arabic_x11:
            return AR_X11[key]
        return DESKTOP_TEXT[key][tuple(LANGUAGES).index(self.language)]

    def label(self, parent, key, color, size, bold=False, top=0):
        import tkinter as tk
        label = tk.Label(parent, text=self.tr(key), fg=color, bg=parent['bg'],
                         anchor='w', justify='left', bd=0, padx=0, pady=self.px(2),
                         font=(self.font, size, 'bold' if bold else 'normal'), wraplength=self.px(462))
        label.pack(fill='x', pady=(self.px(top),0))
        if parent is not self.page and parent['bg'] == PANEL:
            label.bind('<Configure>', lambda event: label.configure(wraplength=max(80, event.width - 6)))
            if self.language == 'ar':
                label.configure(anchor='e', justify='right')
        self.labels.append((label, key))
        return label

    def button(self, parent, key, command, primary=False):
        import tkinter as tk
        btn = tk.Button(parent, text=self.tr(key), command=command,
                        bg=TEAL if primary else FIELD, fg=BG if primary else TEXT,
                        activebackground='#91f5eb' if primary else '#223957',
                        activeforeground=BG if primary else TEXT, cursor='hand2',
                        font=(self.font, 11 if primary else 10, 'bold' if primary else 'normal'),
                        relief='flat', bd=0, highlightthickness=2, highlightbackground=parent['bg'],
                        highlightcolor=GOLD, padx=self.px(9), pady=self.px(9), wraplength=self.px(380))
        btn.bind('<Return>', lambda _: btn.invoke())
        self.labels.append((btn, key))
        return btn

    def set_language(self, _event=None):
        self.language = tuple(LANGUAGES)[self.locale.current()]
        self.locale.selection_clear()
        for widget, key in self.labels:
            if widget.winfo_exists():
                widget.configure(text=self.tr(key))
                if widget.winfo_class() == 'Label' and widget['bg'] == PANEL:
                    rtl = self.language == 'ar'
                    widget.configure(anchor='e' if rtl else 'w', justify='right' if rtl else 'left')
        if self.error_key:
            rtl = self.language == 'ar'
            self.notice.configure(text=self.tr(self.error_key), anchor='e' if rtl else 'w',
                                  justify='right' if rtl else 'left')

    def resize(self, event):
        self.canvas.itemconfigure(self.frame_id, width=event.width)
        self.fit()

    def fit(self, _event=None):
        self.canvas.configure(scrollregion=self.canvas.bbox('all'))
        if self.page.winfo_reqheight() > self.canvas.winfo_height() + 1:
            self.scroll.grid(row=0, column=1, sticky='ns')
        else:
            self.scroll.grid_remove()
            self.canvas.yview_moveto(0)

    def wheel(self, event):
        if self.scroll.winfo_ismapped():
            direction = -1 if event.num == 4 or event.delta > 0 else 1
            self.canvas.yview_scroll(direction, 'units')

    def keep_visible(self, event):
        if event.widget is self.root or not event.widget.winfo_ismapped():
            return
        y = event.widget.winfo_rooty() - self.page.winfo_rooty()
        h = event.widget.winfo_height() + self.px(10)
        top = self.canvas.canvasy(0)
        if y < top or y + h > top + self.canvas.winfo_height():
            self.canvas.yview_moveto(max(0, y-self.px(28)) / max(1,self.page.winfo_height()))

    def size_window(self):
        sw, sh = self.root.winfo_screenwidth(), self.root.winfo_screenheight()
        width = min(self.px(592), sw - 28)
        self.root.minsize(min(self.px(440), width), min(self.px(315), sh - 90))
        self.root.geometry(f'{width}x{max(240, min(self.px(560), sh-90))}')
        self.root.update_idletasks()
        height = min(self.page.winfo_reqheight() + 2, sh - 90)
        self.root.geometry(f'{width}x{height}')
        self.root.update_idletasks()

    def error(self, key=None, focus=None):
        self.error_key = key
        if not key:
            self.notice.pack_forget()
            return
        rtl = self.language == 'ar'
        self.notice.configure(text=self.tr(key), anchor='e' if rtl else 'w',
                              justify='right' if rtl else 'left')
        self.notice.pack_forget()
        if focus:
            self.notice.pack(in_=self.form, after=focus.master, fill='x', pady=(self.px(4), 0))
        else:
            self.notice.pack(before=self.primary, fill='x', pady=(self.px(8), 0))
        if focus:
            focus.focus_set()
            focus.selection_range(0, 'end')
        self.root.update_idletasks()
        if self.scroll.winfo_ismapped():
            # Grow only if the user has not manually reduced the window.
            current, desired = self.root.winfo_height(), self.page.winfo_reqheight()+2
            if self.px(415) < current < desired <= self.root.winfo_screenheight()-90:
                self.root.geometry(f'{self.root.winfo_width()}x{desired}')
                self.root.update_idletasks()
            y = (focus or self.notice).winfo_rooty() - self.page.winfo_rooty()
            self.canvas.yview_moveto(max(0, y-self.px(42)) / max(1,self.page.winfo_height()))

    def setup(self):
        import tkinter as tk
        self.proceed = tk.BooleanVar(self.root, False)
        for key in ('user', 'pass', 'confirm'):
            self.label(self.form, key, TEXT, 10, top=9)
            box = tk.Frame(self.form, bg=FIELD, highlightthickness=1, highlightbackground=BORDER)
            box.pack(fill='x', pady=(self.px(4),0))
            entry = tk.Entry(box, bg=FIELD, fg=TEXT, relief='flat', bd=0, highlightthickness=0, insertbackground=TEAL,
                             selectbackground=TEAL, selectforeground=BG, show='' if key == 'user' else '*',
                             font=(self.font, 11), exportselection=False)
            entry.pack(fill='x', padx=self.px(10), pady=self.px(8))
            entry.bind('<FocusIn>', lambda _, frame=box: frame.configure(highlightbackground=TEAL))
            entry.bind('<FocusOut>', lambda _, frame=box: frame.configure(highlightbackground=BORDER))
            entry.bind('<Return>', lambda _, field=key: self.next_field(field))
            self.entries[key] = entry
        self.size_window()
        self.entries['user'].focus_set()
        cancel = lambda: self.proceed.set(False)
        self.root.protocol('WM_DELETE_WINDOW', cancel)
        self.root.wait_variable(self.proceed)
        self.root.protocol('WM_DELETE_WINDOW', self.root.destroy)
        return self.proceed.get()

    def next_field(self, field):
        if field == 'confirm':
            self.submit()
        else:
            self.entries['pass' if field == 'user' else 'confirm'].focus_set()

    def submit(self):
        if not self.entries:
            return
        try:
            user = email_identity(self.entries['user'].get().strip())
        except ApiError:
            return self.error('invalid_email', self.entries['user'])
        password = self.entries['pass'].get()
        if not 12 <= len(password) <= 256:
            return self.error('invalid_password_length', self.entries['pass'])
        if password != self.entries['confirm'].get():
            return self.error('mismatch', self.entries['confirm'])
        try:
            bootstrap(self.directory, user, password, locale=self.language)
        except ApiError as exc:
            if exc.code in ('invalid_email', 'invalid_password_length'):
                return self.error(exc.code)
            self.fatal = exc
            self.proceed.set(False)
            return
        except Exception as exc:
            self.fatal = exc
            self.proceed.set(False)
            return
        for entry in self.entries.values():
            entry.delete(0, 'end')
        self.entries.clear()
        self.primary.configure(state='disabled', text=self.tr('start'))
        self.proceed.set(True)

    def running(self, url, guides, notices):
        import tkinter as tk
        self.url = url
        self.error()
        for child in self.form.winfo_children():
            child.destroy()
        self.labels = [(widget, key) for widget, key in self.labels
                       if widget.winfo_exists() and widget not in (self.heading, self.subtitle, self.primary)]
        self.accent.configure(bg=TEAL)
        self.labels.extend([(self.heading,'ready'), (self.subtitle,'running'), (self.primary,'open')])
        self.primary.configure(command=self.open_browser, state='normal')
        self.set_language()
        self.label(self.form,'local', MUTED, 10, top=10)
        address_box = tk.Frame(self.form, bg=FIELD, highlightthickness=1, highlightbackground=BORDER)
        address_box.pack(fill='x', pady=(self.px(4), 0))
        address = tk.Entry(address_box, font=(self.mono, 11), relief='flat', bd=0, fg=TEAL,
                           selectbackground=TEAL, selectforeground=BG, readonlybackground=FIELD,
                           highlightthickness=0)
        address.insert(0, url)
        address.configure(state='readonly')
        address.pack(fill='x', padx=self.px(10), pady=self.px(9))
        address.bind('<FocusIn>', lambda _: address_box.configure(highlightbackground=TEAL))
        address.bind('<FocusOut>', lambda _: address_box.configure(highlightbackground=BORDER))
        for files, key in [(guides, 'guides'), (notices, 'licence')]:
            if files:
                self.button(self.form, key, lambda docs=files, name=key: show_documents(
                    self.root, docs, self.tr(name))).pack(fill='x', pady=(self.px(7),0))
        self.button(self.content, 'stop', self.root.destroy).pack(fill='x', pady=(self.px(6),0))
        self.size_window()
        self.canvas.yview_moveto(0)
        self.primary.focus_set()

    def open_browser(self):
        try:
            ok = webbrowser.open(self.url)
        except (webbrowser.Error, OSError):
            ok = False
        self.error(None if ok else 'browser')


def launch(directory, test_window=False):
    import tkinter as tk
    from tkinter import messagebox
    desktop_scaling()
    root = tk.Tk()
    try:
        ui = Desktop(root, directory)
        if needs_bootstrap(directory) and not ui.setup():
            if hasattr(ui, 'fatal'):
                raise ui.fatal
            root.destroy()
            return
        server = make_server(directory, host='127.0.0.1', port=0)
    except Exception as error:
        if test_window:
            root.destroy()
            raise
        messagebox.showerror('AuthzLedger Team', str(error), parent=root)
        root.destroy()
        return
    worker = threading.Thread(target=server.serve_forever, daemon=True)
    worker.start()
    errors = []
    try:
        url = f'http://127.0.0.1:{server.server_address[1]}/'
        guides = guide_files()
        notices = legal_files()
        ui.running(url, guides, notices)
        if test_window:
            def check_window():
                try:
                    if set(GUIDES) != guides.keys():
                        raise RuntimeError('Packaged user guides are missing')
                    if not {'LICENSE','NOTICE.txt','THIRD-PARTY.md'} <= notices.keys():
                        raise RuntimeError('Packaged license or third-party notices are missing')
                    if getattr(sys, 'frozen', False) and 'third-party/INVENTORY.json' not in notices:
                        raise RuntimeError('Packaged dependency license inventory is missing')
                    if not root.winfo_ismapped():
                        raise RuntimeError('The desktop window did not open')
                    with urllib.request.urlopen(url, timeout=10) as response:
                        if response.status != 200 or b'AuthzLedger' not in response.read():
                            raise RuntimeError('The desktop workspace did not respond')
                except Exception as error:
                    errors.append(error)
                finally:
                    root.destroy()
            root.after(300, check_window)
        else:
            root.after_idle(ui.open_browser)
        root.mainloop()
    finally:
        server.shutdown()
        server.server_close()
        worker.join(5)
    if errors:
        raise errors[0]


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description='AuthzLedger Team desktop launcher')
    parser.add_argument('--self-test', action='store_true')
    parser.add_argument('--gui-self-test', action='store_true')
    parser.add_argument('--data-dir', type=Path, default=TEST_HOME)
    args = parser.parse_args()
    if args.gui_self_test:
        with tempfile.TemporaryDirectory() as temp:
            directory = Path(temp)
            bootstrap(directory, 'packaging-admin@example.test', secrets.token_urlsafe(32))
            launch(directory, test_window=True)
    elif args.self_test:
        self_test()
    else:
        launch(args.data_dir)
