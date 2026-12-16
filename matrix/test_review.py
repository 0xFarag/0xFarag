"""Synthetic checks for the proposed AuthzLedger permission matrix."""
from dataclasses import replace
from itertools import product
import unittest

if __package__:
    from .review import Batch, Cell, Record, Rule, Scope, compare
else:
    from review import Batch, Cell, Record, Rule, Scope, compare


READ = Cell("reviewer", "assigned", "case-7", "read")
OTHER = replace(READ, relation="other_workspace")
OUTSIDER = replace(READ, relation="other_tenant")
PUBLISH = Cell("issuer", "assigned", "case-7", "publish")
NO_SIGN = replace(PUBLISH, role="operator")
SCOPE = Scope("firm-1", "mandate-4", "rules-2", (
    Rule(OTHER, READ), Rule(OUTSIDER, READ), Rule(NO_SIGN, PUBLISH),
))


def evidence(release, *pairs):
    rows = tuple(Record("firm-1", "mandate-4", "rules-2", release, cell, result)
                 for cell, result in pairs if result is not None)
    # Only the synthetic fixture builder may derive its own manifest.
    return Batch(release, tuple(r.digest() for r in rows), rows)


class MatrixTests(unittest.TestCase):
    def setUp(self):
        self.old = evidence("v1", (READ, "allow"), (OTHER, "allow"),
                            (OUTSIDER, "deny"), (PUBLISH, "allow"), (NO_SIGN, "allow"))
        self.new = evidence("v2", (READ, "allow"), (OTHER, "deny"), (OUTSIDER, "allow"))

    def test_recorded_permission_change_and_omitted_case(self):
        result = compare(SCOPE, self.old, self.new)
        self.assertEqual([r.outcome for r in result],
                         ["fix_candidate", "regression_candidate", "not_retested"])
        self.assertEqual(result[0].after_pins, (self.new.pins[1], self.new.pins[0]))
        self.assertEqual(result[2].after_pins, (None, None))

    def test_every_control_combination_requires_two_usable_observations(self):
        states = ("allow", "deny", "unknown", None)
        for a, b, c, d in product(states, repeat=4):
            old = evidence("before", (OTHER, a), (READ, b))
            new = evidence("after", (OTHER, c), (READ, d))
            result = compare(SCOPE, old, new)[0].outcome
            if c is None:
                self.assertEqual(result, "not_retested")
            elif d != "allow" or c == "unknown":
                self.assertEqual(result, "inconclusive")
            elif b != "allow" or a in ("unknown", None):
                self.assertEqual(result, "no_baseline")
            else:
                self.assertEqual(result, {
                    ("allow", "deny"): "fix_candidate",
                    ("deny", "allow"): "regression_candidate",
                    ("allow", "allow"): "persistent_mismatch",
                    ("deny", "deny"): "still_matches",
                }[a, c])

    def test_wrong_partition_rejected_even_with_matching_digest(self):
        for field in ("tenant", "mandate", "policy", "release"):
            other = replace(self.new.records[0], **{field: "foreign"})
            with self.assertRaises(ValueError):
                compare(SCOPE, self.old, Batch("v2", (other.digest(),), (other,)))

    def test_corruption_removed_records_and_duplicates_are_errors(self):
        r = self.new.records
        for faulty in (replace(self.new, records=r[:2]),
                       replace(self.new, records=(r[0], replace(r[1], decision="allow"), r[2])),
                       evidence("v2", (READ, "allow"), (READ, "deny")),
                       evidence("v2", (READ, "allow"), (READ, "allow")),
                       evidence("v2", (replace(READ, resource="case-9"), "deny")),
                       self.old):
            with self.assertRaises(ValueError):
                compare(SCOPE, self.old, faulty)

    def test_unrelated_control_cannot_clear_a_case(self):
        for cell in (OTHER, PUBLISH, replace(READ, resource="case-9")):
            with self.assertRaises(ValueError):
                Rule(OTHER, cell)
        swapped = evidence("v2", (PUBLISH, "allow"), (OTHER, "deny"))
        self.assertEqual(compare(SCOPE, self.old, swapped)[0].outcome, "inconclusive")

    def test_ambiguous_policy_rejected(self):
        with self.assertRaises(ValueError):
            replace(SCOPE, rules=(SCOPE.rules[0], SCOPE.rules[0]))
        with self.assertRaises(ValueError):
            replace(SCOPE, rules=(Rule(OTHER, READ), Rule(READ, OTHER)))

    def test_reject_non_decisions_and_uncontrolled_identifiers(self):
        with self.assertRaises(ValueError):
            evidence("v3", (READ, "200"))
        with self.assertRaises(ValueError):
            replace(SCOPE, tenant="")
        with self.assertRaises(ValueError):
            replace(SCOPE, rules=())


if __name__ == "__main__":
    unittest.main()
