"""Compare recorded access decisions. No network, execution, or signing.

The caller supplies an independently authenticated policy, release order and
manifest of decision digests. A matching digest does not authenticate its source.
Only synthetic or explicitly authorized, pre-reviewed records belong here.
Results are prompts for a reviewer. They never close or confirm findings.
"""
from dataclasses import dataclass
from hashlib import sha256
from json import dumps
from re import fullmatch

MAX_CASES = 1024  # Local review budget, not a protocol limit.


def _keys(*values):
    if any(type(s) is not str or not fullmatch(r"[a-z0-9][a-z0-9_.-]{0,63}", s)
           for s in values):
        raise ValueError("expected a bounded opaque identifier")


@dataclass(frozen=True, order=True)
class Cell:
    role: str
    relation: str  # relationship to the resource, e.g. assigned, other_workspace
    resource: str
    action: str

    def __post_init__(self):
        _keys(self.role, self.relation, self.resource, self.action)


@dataclass(frozen=True)
class Rule:
    denied: Cell
    permitted: Cell  # positive control for the same action on the same resource

    def __post_init__(self):
        a, b = self.denied, self.permitted
        if (type(a) is not Cell or type(b) is not Cell or a == b or
                (a.resource, a.action) != (b.resource, b.action)):
            raise ValueError("invalid control pair")


@dataclass(frozen=True)
class Scope:
    tenant: str
    mandate: str
    policy: str
    rules: tuple[Rule, ...]

    def __post_init__(self):
        _keys(self.tenant, self.mandate, self.policy)
        if (type(self.rules) is not tuple or not 1 <= len(self.rules) <= MAX_CASES
                or any(type(x) is not Rule for x in self.rules)):
            raise ValueError("invalid scope")
        forbidden = {r.denied for r in self.rules}
        if (len(forbidden) != len(self.rules)
                or forbidden & {r.permitted for r in self.rules}):
            raise ValueError("ambiguous policy")


@dataclass(frozen=True)
class Record:
    tenant: str
    mandate: str
    policy: str
    release: str
    cell: Cell
    decision: str  # reviewed outcome, not an HTTP status

    def __post_init__(self):
        _keys(self.tenant, self.mandate, self.policy, self.release)
        if type(self.cell) is not Cell or type(self.decision) is not str or (
                self.decision not in ("allow", "deny", "unknown")):
            raise ValueError("invalid record")

    def digest(self) -> str:
        c = self.cell
        fields = ["authzledger/matrix-record/v1", self.tenant, self.mandate,
                  self.policy, self.release, c.role, c.relation, c.resource,
                  c.action, self.decision]
        return sha256(dumps(fields, separators=(",", ":")).encode("ascii")).hexdigest()


@dataclass(frozen=True)
class Batch:
    release: str
    pins: tuple[str, ...]  # trusted hashes of all records selected for this run
    records: tuple[Record, ...]


def _index(scope, batch):
    if type(batch) is not Batch:
        raise ValueError("expected batch")
    _keys(batch.release)
    allowed = {cell for rule in scope.rules for cell in (rule.denied, rule.permitted)}
    if (type(batch.pins) is not tuple or type(batch.records) is not tuple
            or len(batch.pins) != len(batch.records) or len(batch.pins) > len(allowed)
            or any(type(pin) is not str or not fullmatch("[a-f0-9]{64}", pin)
                   for pin in batch.pins)):
        raise ValueError("invalid or incomplete manifest")
    if len(set(batch.pins)) != len(batch.pins):
        raise ValueError("duplicate digest")
    remaining = set(batch.pins)
    indexed = {}
    for r in batch.records:
        if type(r) is not Record or (
            r.tenant, r.mandate, r.policy, r.release
        ) != (scope.tenant, scope.mandate, scope.policy, batch.release):
            raise ValueError("outside review context")
        if r.cell not in allowed or r.cell in indexed:
            raise ValueError("unknown or duplicate cell")
        digest = r.digest()
        if digest not in remaining:
            raise ValueError("record not in trusted manifest")
        remaining.remove(digest)
        indexed[r.cell] = r
    return indexed


def _result(rule, indexed):
    trial = indexed.get(rule.denied)
    control = indexed.get(rule.permitted)
    if trial is None:
        return "not_retested"
    if control is None or control.decision != "allow" or trial.decision == "unknown":
        return "inconclusive"
    return "mismatch" if trial.decision == "allow" else "match"


_TRANSITIONS = {
    ("match", "match"): "still_matches",
    ("match", "mismatch"): "regression_candidate",
    ("mismatch", "match"): "fix_candidate",
    ("mismatch", "mismatch"): "persistent_mismatch",
}


@dataclass(frozen=True)
class Review:
    rule: Rule
    before: str
    after: str
    outcome: str
    # Each pair is (trial, positive control). None means no evidence for that cell.
    before_pins: tuple[str | None, str | None]
    after_pins: tuple[str | None, str | None]


def compare(scope: Scope, baseline: Batch, followup: Batch) -> tuple[Review, ...]:
    """Caller defines the trusted chronological order. Refuse ambiguous input."""
    if type(scope) is not Scope:
        raise ValueError("missing authorized scope")
    left, right = _index(scope, baseline), _index(scope, followup)
    if baseline.release == followup.release:
        raise ValueError("distinct release identifiers required")

    def evidence(rule, values):
        return tuple(values[c].digest() if c in values else None
                     for c in (rule.denied, rule.permitted))

    reports = []
    for rule in scope.rules:
        before, after = _result(rule, left), _result(rule, right)
        fallback = after if after in ("not_retested", "inconclusive") else "no_baseline"
        reports.append(Review(rule, before, after, _TRANSITIONS.get((before, after), fallback),
                              evidence(rule, left), evidence(rule, right)))
    return tuple(reports)
