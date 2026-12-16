"""Create a deterministic offline ZIP from an explicit public allow-list."""
from pathlib import Path
from hashlib import sha256
from zipfile import ZIP_STORED, ZipFile, ZipInfo
import importlib.util

root = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('build', root/'web'/'build.py')
builder = importlib.util.module_from_spec(spec)
spec.loader.exec_module(builder)
builder.build()
files = [
    'LICENSE', 'AUTHZLEDGER_RIGHTS.md', 'NOTICE.txt', 'README.md', 'tools/package.py',
    'advance/03-Protokoll.md', 'advance/TESTS.md', 'advance/RELEASE.md',
    'matrix/review.py', 'matrix/test_review.py',
    'protocol/verify.cjs', 'protocol/verify.test.cjs', 'protocol/example.cjs',
    'protocol/cli.cjs', 'protocol/register.cjs', 'protocol/interop.py',
    'protocol/anchors.schema.json', 'protocol/packet.schema.json', 'protocol/profile.cddl',
    'fixtures/packet.json', 'fixtures/anchors.json', 'fixtures/register.json',
    'fixtures/expected.json', 'fixtures/observations.json', 'web/build.py', 'web/copy.json',
    'web/verify.js', 'web/verify.css', 'web/site.css', 'web/test_site.py', 'web/mark.svg',
    'web/dist/mark.svg', 'web/dist/site.css', 'web/dist/verify.css', 'web/dist/verify.js',
    'web/dist/index.html'
]
files += ['web/dist/'+lang+'/'+route+'.html' for lang in builder.LOCALES for route in builder.ROUTES]
output = root/'release'
output.mkdir(exist_ok=True)
name = 'AuthzLedger-Advance-1.5.5'
archive = output/(name+'.zip')
with ZipFile(archive, 'w', compression=ZIP_STORED) as z:
    for rel in sorted(files):
        path = root/rel
        if not path.is_file() or path.resolve() != path:
            raise ValueError('Expected a regular source file: '+rel)
        data = path.read_bytes()
        if b'\r' in data:
            data = data.replace(b'\r\n', b'\n')
        info = ZipInfo(name+'/'+rel, (2026, 12, 16, 0, 0, 0))
        info.create_system = 3
        info.external_attr = 0o100644 << 16
        z.writestr(info, data)
line = sha256(archive.read_bytes()).hexdigest()+'  '+archive.name+'\n'
(output/'SHA256SUMS').write_bytes(line.encode('ascii'))
print(line.strip())
