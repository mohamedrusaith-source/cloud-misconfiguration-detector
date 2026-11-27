import os
import tempfile
import unittest
from rule_loader import RuleLoader, RuleValidationError
from rule_engine import RuleEngine

RULES_PATH = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "rules.yaml"))


class TestRuleEngineAndLoader(unittest.TestCase):
    def test_load_authoritative_rules_yaml_succeeds(self):
        loader = RuleLoader(rules_path=RULES_PATH)
        aws_rules = loader.get_rules_for_cloud("aws")
        azure_rules = loader.get_rules_for_cloud("azure")
        gcp_rules = loader.get_rules_for_cloud("gcp")
        self.assertEqual(len(aws_rules), 5)
        self.assertEqual(len(azure_rules), 5)
        self.assertEqual(len(gcp_rules), 5)

    def test_strict_boolean_vs_numeric_separation_regression(self):
        """Regression for DEF-12: 0 must not match False, and 1 must not match True."""
        engine = RuleEngine([
            {
                "id": "BOOL-FALSE-RULE",
                "resource_type": "test_res",
                "severity": "HIGH",
                "description": "Flag must be boolean False",
                "conditions": [{"flag": False}],
            },
            {
                "id": "BOOL-TRUE-RULE",
                "resource_type": "test_res",
                "severity": "HIGH",
                "description": "Flag must be boolean True",
                "conditions": [{"flag": True}],
            },
        ])
        # Numeric 0 and 1 must NOT match boolean conditions
        self.assertEqual(engine.evaluate({"resource_type": "test_res", "resource_name": "r0", "flag": 0}), [])
        self.assertEqual(engine.evaluate({"resource_type": "test_res", "resource_name": "r1", "flag": 1}), [])

        # Exact boolean False and True MUST match their respective rules
        f_false = engine.evaluate({"resource_type": "test_res", "resource_name": "rf", "flag": False})
        self.assertEqual(len(f_false), 1)
        self.assertEqual(f_false[0]["rule_id"], "BOOL-FALSE-RULE")

        f_true = engine.evaluate({"resource_type": "test_res", "resource_name": "rt", "flag": True})
        self.assertEqual(len(f_true), 1)
        self.assertEqual(f_true[0]["rule_id"], "BOOL-TRUE-RULE")

    def test_missing_fields_and_none_values_do_not_trigger_findings(self):
        """Missing keys or None values (unknown state) must not trigger false positives."""
        engine = RuleEngine([
            {
                "id": "TEST-NONE",
                "resource_type": "vm",
                "severity": "MEDIUM",
                "description": "Endpoint protection disabled",
                "conditions": [{"endpoint_protection": False}],
            }
        ])
        self.assertEqual(engine.evaluate({"resource_type": "vm", "resource_name": "vm1", "endpoint_protection": None}), [])
        self.assertEqual(engine.evaluate({"resource_type": "vm", "resource_name": "vm2"}), [])

    def test_numeric_and_membership_operators(self):
        """Verify gt, gte, lt, lte, in, not_in, and contains operators."""
        engine = RuleEngine([
            {
                "id": "OP-GT-90",
                "resource_type": "iam_key",
                "severity": "HIGH",
                "description": "Key older than 90 days",
                "conditions": [{"age_days": {"gt": 90}}],
            },
            {
                "id": "OP-GTE-14",
                "resource_type": "policy",
                "severity": "MEDIUM",
                "description": "Length >= 14",
                "conditions": [{"min_len": {"gte": 14}}],
            },
            {
                "id": "OP-IN-PORTS",
                "resource_type": "sg",
                "severity": "HIGH",
                "description": "Port in critical list",
                "conditions": [{"port": {"in": [22, 3389]}}],
            },
            {
                "id": "OP-CONTAINS-MEMBER",
                "resource_type": "binding",
                "severity": "CRITICAL",
                "description": "Public member present",
                "conditions": [{"members": {"contains": "allUsers"}}],
            },
        ])
        # gt
        self.assertEqual(engine.evaluate({"resource_type": "iam_key", "resource_name": "k1", "age_days": 90}), [])
        self.assertEqual(len(engine.evaluate({"resource_type": "iam_key", "resource_name": "k2", "age_days": 91})), 1)
        # Boolean True must not match numeric gt/gte
        self.assertEqual(engine.evaluate({"resource_type": "iam_key", "resource_name": "k3", "age_days": True}), [])

        # gte
        self.assertEqual(engine.evaluate({"resource_type": "policy", "resource_name": "p1", "min_len": 13}), [])
        self.assertEqual(len(engine.evaluate({"resource_type": "policy", "resource_name": "p2", "min_len": 14})), 1)

        # in
        self.assertEqual(len(engine.evaluate({"resource_type": "sg", "resource_name": "sg1", "port": 22})), 1)
        self.assertEqual(engine.evaluate({"resource_type": "sg", "resource_name": "sg2", "port": 443}), [])

        # contains
        self.assertEqual(
            len(engine.evaluate({"resource_type": "binding", "resource_name": "b1", "members": ["user:a", "allUsers"]})),
            1,
        )
        self.assertEqual(
            engine.evaluate({"resource_type": "binding", "resource_name": "b2", "members": ["user:a"]}),
            [],
        )

    def test_any_or_condition_block(self):
        engine = RuleEngine([
            {
                "id": "OR-RULE",
                "resource_type": "bucket",
                "severity": "HIGH",
                "description": "Public via ACL or Policy",
                "conditions": [
                    {
                        "any": [
                            {"acl_public": True},
                            {"policy_public": True},
                        ]
                    }
                ],
            }
        ])
        self.assertEqual(len(engine.evaluate({"resource_type": "bucket", "acl_public": False, "policy_public": True})), 1)
        self.assertEqual(engine.evaluate({"resource_type": "bucket", "acl_public": False, "policy_public": False}), [])

    def test_validation_rejects_duplicate_rule_ids(self):
        with self.assertRaises(RuleValidationError):
            RuleEngine([
                {"id": "DUP-001", "resource_type": "a", "conditions": [{"x": True}]},
                {"id": "DUP-001", "resource_type": "b", "conditions": [{"y": False}]},
            ])

    def test_validation_rejects_unsupported_operator(self):
        with self.assertRaises(RuleValidationError):
            RuleEngine([
                {"id": "BAD-OP", "resource_type": "a", "conditions": [{"x": {"regex_match": ".*"}}]}
            ])

    def test_validation_rejects_malformed_yaml_rules(self):
        with tempfile.NamedTemporaryFile("w", suffix=".yaml", delete=False) as tf:
            tf.write("aws:\n  - id: MISSING-CONDITIONS\n    resource_type: s3_bucket\n")
            temp_path = tf.name
        try:
            with self.assertRaises(RuleValidationError):
                RuleLoader(rules_path=temp_path)
        finally:
            os.remove(temp_path)


if __name__ == "__main__":
    unittest.main()
