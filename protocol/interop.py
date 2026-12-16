"""Independent decode of the fixed public vector with cbor2, cryptography and jsonschema.
This development check accepts only the checked-in fixture, never customer-supplied data.
"""
import base64
import json
from hashlib import sha256
from pathlib import Path
from cbor2 import loads, dumps, CBORTag
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from jsonschema import Draft202012Validator

ROOT = Path(__file__).resolve().parents[1]


def decode(text):
    return base64.urlsafe_b64decode(text + '=' * (-len(text) % 4))


def canon(x):
    return json.dumps(x, sort_keys=True, separators=(',', ':')).encode()


def cbor(x):
    return dumps(x, canonical=True)


def digest(b):
    return sha256(b).digest()


def verify():
    if not __debug__:
        raise RuntimeError("Run with assertions enabled")
    data = {}
    for name in ('packet', 'anchors'):
        schema = json.loads((ROOT/'protocol'/(name+'.schema.json')).read_text())
        data[name] = json.loads((ROOT/'fixtures'/(name+'.json')).read_text())
        Draft202012Validator.check_schema(schema)
        Draft202012Validator(schema).validate(data[name])
    p, pins = data['packet'], data['anchors']
    expected = json.loads((ROOT/'fixtures/expected.json').read_text())
    register = json.loads((ROOT/'fixtures/register.json').read_text())

    def signature(role, h, payload, sig):
        raw = decode(pins[role])
        head = loads(h)
        assert head[1] == -19 and head[4] == digest(raw)
        assert head[15] == {1: 'urn:authzledger:demo:'+role, 2: expected['subject'], 6: p['registeredAt']}
        assert head.get(395 if role == 'log' else 3) == (1 if role == 'log' else 'application/json')
        Ed25519PublicKey.from_public_bytes(raw).verify(sig, cbor(['Signature1', h, b'', payload]))

    leaves = []
    for i, (field, role) in enumerate((('statement', 'issuer'), ('review', 'reviewer'))):
        blob = decode(p[field])
        envelope = loads(blob)
        assert envelope.tag == 18 and cbor(envelope) == blob
        h, u, payload, sig = envelope.value
        signature(role, h, payload, sig)
        body = json.loads(payload)
        if i == 0:
            assert body['evidence'] == digest(canon(p['evidence'])).hex()
            assert body['decisions'] == expected['decisions']
        else:
            assert body['statement'] == digest(decode(register['entries'][0])).hex()
        clean = cbor(CBORTag(18, [h, {}, payload, sig]))
        assert clean == decode(register['entries'][i])
        leaf = digest(b'\x00'+clean)
        leaves.append(leaf)
        receipt = loads(u[394][0])
        assert receipt.tag == 18
        lh, lu, detached, ls = receipt.value
        assert detached is None and ls == decode(p['receiptSignature'])
        size, index, path = loads(lu[396][-1][0])
        assert (size, index, len(path)) == (2, i, 1)
        root = digest(b'\x01'+(path[0]+leaf if i else leaf+path[0]))
        assert root.hex() == register['root'] == expected['root']
        signature('log', lh, root, ls)
    assert digest(b'\x01'+b''.join(leaves)).hex() == expected['root']
    print('Two external CBOR decodes, two statement signatures, two inclusion proofs and both schemas passed.')


if __name__ == '__main__':
    verify()
