"""Build the local AuthzLedger Advance reference pages with Python's standard library."""
from __future__ import annotations

from html import escape
from pathlib import Path
import json
import shutil

SOURCE = Path(__file__).resolve().parent
DIST = SOURCE / "dist"
VERSION = "1.5.5"
ROUTES = ("index", "protocol", "product", "verify", "pricing", "trust", "docs", "research", "company")
LOCALES = {"de": "Deutsch", "en": "English", "fr": "Français", "it": "Italiano", "ar": "العربية"}
MAIL = '<a href="mailto:contact@authzledger.com"><bdi>contact@authzledger.com</bdi></a>'
BRAND = '<bdi>AuthzLedger</bdi>'
PRICE = (("Pilot", "2’400"), ("Guided", "+2’400"), ("Solo", "1’200"), ("Team", "4’800"), ("Consultancy", "9’600"))


def clean(value):
    if isinstance(value, list):
        return [clean(item) for item in value]
    if isinstance(value, dict):
        return {key: clean(item) for key, item in value.items()}
    if not isinstance(value, str) or not value.strip():
        raise ValueError("Empty or invalid translation")
    return escape(value)


def numbered(pairs):
    entries = ''.join(f'<li><span class="seq" aria-hidden="true">{n:02d}</span><h3>{a}</h3><p>{b}</p></li>'
                      for n,(a,b) in enumerate(pairs, 1))
    return f'<ol class="records">{entries}</ol>'


def article(title, paragraphs):
    body = ''.join(f'<p>{text}</p>' for text in paragraphs)
    return f'<article class="reading"><h2>{title}</h2><div>{body}</div></article>'


def contents(page, t):
    flow = [(t[k], t[v]) for k,v in zip(("case","control","finding","retest","handover"),
                                        ("scope","compare","confirm","newtest","freeze"))]
    if page == "index":
        selectors = ''.join(
            f'<input id="stage{i}" type="radio" name="stage" {"checked" if i == 2 else ""}>'
            f'<label for="stage{i}">{t[k]}</label>'
            for i,k in enumerate(("control","before","after")))
        stages = ''.join(f'<p class="stage stage{i}">{t[k]}</p>'
                         for i,k in enumerate(("expected","original","checked")))
        return f"""
        <section class="first">{seal()}<div class="shell hero">
          <div class="intro">
            <div class="kicker">Advance <bdi>{VERSION}</bdi></div>
            <h1>{t['hero'][0]} <em>{t['hero'][1]}</em></h1>
            <p class="lead">{t['lead']}</p>
            <a class="primary" href="verify.html">{t['proof']}<span aria-hidden="true"><svg viewBox="0 0 20 20" width="20" height="20" fill="none" stroke="currentColor" stroke-width="1.6"><path d="M3 17 17 3M4 3h13v13"/></svg></span></a>
            <small>{t['noSeat']}</small>
          </div>
          <section class="file" aria-label="{t['sample']}">
            <div class="filetop"><span>{t['sample']}</span><bdi>AL / 07</bdi></div>
            <h2>{t['caseTitle']}</h2>
            <fieldset><legend class="sr">{t['step']}</legend>{selectors}
            <div class="stagebox" aria-live="polite">{stages}</div></fieldset>
            <div class="decisions"><div class="kicker">{t['decision']}</div>
            <div><span>{t['statement']}</span><b class="ok">{t['fixed']}</b></div>
            <div><span>{t['export']}</span><b class="hold">{t['unseen']}</b></div></div>
            <p class="caption">{t['copyNote']}</p>
          </section>
        </div></section>
        <section class="shell section"><div class="kicker">{t['eyebrow']}</div>
          <h2>{t['workflow']}</h2>{numbered(flow)}
          {article(t['check'], [t['trust'], f'<a href="docs.html">{t["handbook"]}</a>'])}
        </section>"""
    intro, body = {
        "protocol": (t['proIntro'], numbered(zip(('COSE_Sign1','SHA-256',t['receipt']), t['proSteps'])) +
                     article(t['check'], [t['trust'], t['verifyIntro']])),
        "product": (t['productIntro'], numbered(flow) +
                    article(t['formats'], ['<bdi>JSON · HTML · PDF</bdi>',t['trust']])),
        "verify": (t['verifyIntro'], f'<div id="verify-app"></div><noscript>{t["noScript"]}</noscript>' +
                   article(t['handbook'], [t['docsIntro'], f'<a href="docs.html">{t["handbook"]}</a>'])),
        "pricing": (t['sales'], price_section(t)),
        "trust": (t['printTip'], trust_section(t)),
        "docs": (t['docsIntro'], numbered((a,t[f'guide{i}']) for i,a in enumerate(
            (t['handover'],'Ed25519','SHA-256',t['decision']),1)) +
            article(t['cli'][0],[t['cli'][1],
                    '<code dir="ltr">node protocol/cli.cjs fixtures/packet.json --trust fixtures/anchors.json</code>'])),
        "research" : (t['researchIntro'], numbered(zip(t['researchRows'][::2],t['researchRows'][1::2]))),
        "company": (t['reference'], company_section(t)),
    }[page]
    title = t['pageNames'][ROUTES.index(page)]
    return f"""
    <section class="first inner">{seal()}<div class="shell">
      <div class="kicker">Advance <bdi>{VERSION}</bdi></div>
      <h1>{title}</h1>
      <p class="lead">{intro}</p>
    </div></section>
    <section class="shell section content-{page}">{body}</section>"""


def price_section(t):
    once, annual, solo, team, consultancy, guided, contact = t['conditions']
    rows = [(t['fee'],'0', '',t['noSeat'])]
    rows += [(label, cost, once if i < 2 else annual, text)
             for i,((label,cost),text) in enumerate(zip(PRICE,(t['plan'],guided,solo,team,consultancy)))]
    html = ''.join(f'<div><dt>{name}</dt><dd><bdi>CHF {price}</bdi><small>{period}</small></dd>'
                   f'<dd>{details}</dd></div>' for name,price,period,details in rows)
    return f'<dl class="rates">{html}</dl>' + article(contact, [t['terms'],MAIL])


def trust_section(t):
    faq = ''.join(f'<details><summary>{q}</summary><p>{a}</p></details>' for q,a in t['questions'])
    title, report = t['securityReport']
    return f'<h2>{t["faq"]}</h2><div class="answers">{faq}</div>' + article(title,[report, MAIL])


def company_section(t):
    legal, founder, country, address, uid, pending, contact, privacy, rights = t['identity']
    city, unknown, responsibility = t['legal']
    return (article(legal,[f'{founder} · <bdi>Nasser Aldin Farag (0xFarag)</bdi> · {city}, {country}',
                           f'{address} · {pending}',f'{uid} · {pending}',f'{unknown} · {pending}',
                           f'{responsibility} · <bdi>Nasser Aldin Farag</bdi>', f'{contact} · {MAIL}']) +
            article(privacy,t['privacy'][:-1]) + article(rights,[t['privacy'][-1]]))


def seal():
    # Interlaced lines echo the printing on a document seal; there is no trust signal here.
    loops = ''.join(f'<ellipse rx="234" ry="146" transform="rotate({n * 4})"/>' for n in range(45))
    return f'<svg aria-hidden="true" class="ornament" viewBox="-260 -260 520 520" fill="none" stroke="currentColor">{loops}</svg>'


def render(lang, page, t, root=False):
    prefix = '' if root else '../'
    nav_prefix = 'de/' if root else ''
    menu, language, skip, reference = t['nav']
    name = t['pageNames'][ROUTES.index(page)]
    direction = 'rtl' if lang == "ar" else 'ltr'
    nav_items = {}
    for route,label in zip(ROUTES, t['pageNames']):
        active = ' aria-current="page"' if page == route else ''
        nav_items[route] = f'<a href="{nav_prefix}{route}.html"{active}>{label}</a>'
    mainnav = ''.join(nav_items[r] for r in ("product","protocol","pricing","trust","docs"))
    fullnav = ''.join(nav_items.values())
    langlinks = ''.join(f'<a href="{prefix}{code}/{page}.html" hreflang="{code}" lang="{code}" dir="auto">{label}</a>'
                        for code,label in LOCALES.items())
    verifier = ''
    if page == 'verify':
        verifier = f'<link rel="stylesheet" href="{prefix}verify.css"><script defer src="{prefix}verify.js"></script>'
    body = contents(page,t)
    if root:
        body = body.replace('href="verify.html"', 'href="de/verify.html"').replace(
            'href="docs.html"', 'href="de/docs.html"')
    primary = '' if page in ('index','verify') else f'<a class="primary" href="verify.html">{t["proof"]}<span aria-hidden="true"><svg viewBox="0 0 20 20" width="20" height="20" fill="none" stroke="currentColor" stroke-width="1.6"><path d="M3 17 17 3M4 3h13v13"/></svg></span></a>'
    return f"""<!doctype html>
<html lang="{lang}" dir="{direction}">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="referrer" content="no-referrer">
<meta name="robots" content="noindex,nofollow">
<meta name="theme-color" content="#071722">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'self'; script-src 'self'; img-src 'self'; base-uri 'none'; form-action 'none'">
<title>{name} · AuthzLedger Advance {VERSION}</title>
<link rel="icon" type="image/svg+xml" href="{prefix}mark.svg">
<link rel="stylesheet" href="{prefix}site.css">{verifier}
</head>
<body>
<a href="#main" class="skip">{skip}</a>
<header class="mast"><div class="shell mastin">
 <a href="{nav_prefix}index.html" class="brand" aria-label="AuthzLedger · {t['back']}"><img src="{prefix}mark.svg" width="41" height="41" alt="">{BRAND}</a>
 <nav class="desk" aria-label="{menu}">{mainnav}</nav>
 <div class="tools">
 <details name="navigation" class="drop locales"><summary aria-label="{language} · {LOCALES[lang]}"><bdi>{lang.upper()}</bdi></summary>
 <nav aria-label="{language}">{langlinks}</nav></details>
 <details name="navigation" class="drop sitemap"><summary aria-label="{menu}"><span class="hamburger" aria-hidden="true"></span></summary>
 <nav aria-label="{menu}">{fullnav}</nav></details>
 </div>
</div></header>
<main id="main">
{body}
{f'<div class="shell action">{primary}</div>' if primary else ''}
</main>
<footer class="base"><div class="shell">
 <div class="status"><span>{t['role']}</span><span>{reference} · <bdi>Advance {VERSION}</bdi></span></div>
 <nav aria-label="{menu}">{fullnav}</nav>
 <div class="fine"><small>{t['reference']}</small><bdi>© AuthzLedger · 0xFarag</bdi></div>
</div></footer>
</body>
</html>
"""


def build():
    copy = clean(json.loads((SOURCE/'copy.json').read_text(encoding='utf-8')))
    if set(copy) != set(LOCALES):
        raise ValueError("Unexpected locale set")
    DIST.mkdir(exist_ok=True)
    # Embed only the two synthetic fixtures. User-selected files are handled separately by the offline UI.
    core = (SOURCE.parent/'protocol/verify.cjs').read_text(encoding='utf-8')
    packet = (SOURCE.parent/'fixtures/packet.json').read_text(encoding='utf-8').strip()
    anchors = (SOURCE.parent/'fixtures/anchors.json').read_text(encoding='utf-8').strip()
    ui = (SOURCE/'verify.js').read_text(encoding='utf-8')
    json.loads(packet)
    json.loads(anchors)
    js = core + '\nconst sample = ' + packet + ';\nconst pins = ' + anchors + ';\n' + ui
    (DIST/'verify.js').write_text(js, encoding='utf-8')
    for file in ('site.css','mark.svg','verify.css'):
        shutil.copyfile(SOURCE/file, DIST/file)
    for lang, t in copy.items():
        if set(t) != set(copy["en"]) or len(t["pageNames"]) != len(ROUTES) or len(t["questions"]) != 10:
            raise ValueError(f"Incomplete locale {lang}")
        (DIST/lang).mkdir(exist_ok=True)
        for page in ROUTES:
            (DIST/lang/f'{page}.html').write_text(render(lang,page,t), encoding='utf-8')
    (DIST/'index.html').write_text(render('de','index',copy['de'],True),encoding='utf-8')


if __name__ == '__main__':
    build()
    print(f"{len(LOCALES) * len(ROUTES)} pages + German entry page in {DIST}")
