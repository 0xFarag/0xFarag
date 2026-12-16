"""Build and check every generated route. Optional --browser requires Playwright plus Chromium."""
import argparse
from html.parser import HTMLParser
from urllib.parse import urlsplit
from build import build, DIST, VERSION, LOCALES, ROUTES


class Inspect(HTMLParser):
    def __init__(self):
        super().__init__()
        self.ids = set()
        self.urls = []
        self.langs = set()
        self.ctas = self.h1 = 0

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == "html":
            self.lang = a["lang"]
            self.direction = a["dir"]
        if 'id' in a:
            assert a['id'] not in self.ids
            self.ids.add(a['id'])
        if 'hreflang' in a:
            self.langs.add(a["hreflang"])
        if tag == 'h1':
            self.h1 += 1
        if 'primary' in a.get('class', '').split():
            self.ctas += 1
            assert a['href'].endswith('verify.html')
        self.urls.extend(a[k] for k in ('href','src') if k in a)


def check():
    build()
    files = sorted(DIST.rglob("*.html"))
    assert len(files) == 1 + len(LOCALES)*len(ROUTES)
    for file in files:
        doc = Inspect()
        html = file.read_text(encoding='utf-8')
        doc.feed(html)
        assert VERSION in html and doc.h1 == 1 and doc.langs == set(LOCALES), file
        assert doc.lang == (file.parent.name if file.parent != DIST else 'de')
        assert doc.direction == ('rtl' if doc.lang == 'ar' else 'ltr')
        assert doc.ctas == (file.stem != "verify")
        assert ("verify-app" in doc.ids) == (file.stem == 'verify')
        for link in doc.urls:
            if link == 'mailto:contact@authzledger.com':
                continue
            u = urlsplit(link)
            assert link and not (u.scheme or u.netloc or u.query)
            dest = (file.parent/u.path).resolve() if u.path else file
            assert DIST in dest.parents and dest.is_file(), (file,link)
            if u.fragment:
                assert dest == file and u.fragment in doc.ids
    print(f'{len(files)} documents checked. Local assets, fragments, versions and language links resolved.')
    return files


def browser(files, executable):
    from playwright.sync_api import sync_playwright
    with sync_playwright() as p:
        chrome = p.chromium.launch(executable_path=executable)
        tab = chrome.new_page()
        errors = []
        tab.on("pageerror", lambda err: errors.append(str(err)))
        tab.on("console", lambda msg: errors.append(msg.text) if msg.type == 'error' else None)
        tab.route("**/*", lambda r: r.continue_() if r.request.url.startswith(DIST.as_uri()+'/')
                  else (errors.append(r.request.url), r.abort()))
        for file in files:
            tab.goto(file.as_uri())
            for width in [320, 390, 768, 980, 1440]:
                tab.set_viewport_size({"width":width,"height":900})
                assert tab.evaluate("document.documentElement.scrollWidth <= innerWidth"), (file,width)
            if file.stem == 'index':
                for i in range(3):
                    tab.locator(f'label[for=stage{i}]').click()
                    assert tab.locator(f'.stage{i}').is_visible()
                tab.locator(".locales summary").click()
                assert tab.locator(".locales a:visible").count() == len(LOCALES)
                tab.locator(".sitemap summary").click()
                assert tab.locator(".sitemap a:visible").count() == len(ROUTES)
            if file.stem == 'verify':
                tab.set_viewport_size({"width":320,"height":880})
                controls = tab.locator('#verify-app .proof-actions button')
                for i, verdict in enumerate(('match','reject')):
                    controls.nth(i).click()
                    tab.locator(f'#verify-app section[data-verdict="{verdict}"]').wait_for(timeout=3000)
                    assert tab.evaluate("document.documentElement.scrollWidth <= innerWidth"), (file,verdict)
                tab.locator('#verify-app summary').click()
                form = tab.locator('#verify-app input[type=file]')
                for i,name in enumerate(('packet.json','anchors.json')):
                    form.nth(i).set_input_files(DIST.parent.parent/'fixtures'/name)
                check_files = tab.locator('#verify-app details button')
                check_files.first.click()
                tab.locator('#verify-app section[data-verdict=match]').wait_for(timeout=3000)
                assert tab.evaluate("document.documentElement.scrollWidth <= innerWidth"), file
                check_files.last.click()
                assert check_files.first.is_disabled() and not tab.locator('#verify-app section').inner_text()
            if file.stem == 'trust':
                tab.locator('.answers summary').first.click()
                assert tab.locator('.answers p').first.is_visible()
            assert not errors, (file,errors)
        chrome.close()
        print('All pages rendered in Chromium. No unexpected page errors or external requests.')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--browser',action='store_true')
    parser.add_argument('--chromium',help='Optional path to a local Chromium executable')
    args = parser.parse_args()
    pages = check()
    if args.browser:
        browser(pages,args.chromium)
