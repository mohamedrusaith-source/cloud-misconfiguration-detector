# rule_loader.py
from typing import Dict, List, Any
import yaml


class RuleValidationError(ValueError):
    """Raised when rules.yaml is malformed or contains invalid/duplicate rules."""
    pass


class RuleLoader:
    REQUIRED_RULE_FIELDS = ("id", "resource_type", "conditions")
    VALID_SEVERITIES = {"LOW", "MEDIUM", "HIGH", "CRITICAL"}
    SUPPORTED_OPERATORS = {"eq", "ne", "gt", "gte", "lt", "lte", "in", "not_in", "contains"}

    def __init__(self, rules_path: str = "rules.yaml", validate: bool = True):
        self.rules_path = rules_path
        with open(rules_path, "r", encoding="utf-8") as fh:
            loaded = yaml.safe_load(fh)
        if loaded is None:
            loaded = {}
        if not isinstance(loaded, dict):
            raise RuleValidationError(f"Expected top-level mapping in {rules_path}, got {type(loaded).__name__}")
        self.rules: Dict[str, List[Dict[str, Any]]] = loaded
        if validate:
            self.validate_rules()

    def validate_rules(self) -> None:
        """
        Validate all loaded rules for required fields, duplicate IDs,
        valid severities, and supported condition structures/operators.
        """
        seen_ids = set()
        for cloud, cloud_rules in self.rules.items():
            if cloud_rules is None:
                continue
            if not isinstance(cloud_rules, list):
                raise RuleValidationError(f"Rules for cloud '{cloud}' must be a list, got {type(cloud_rules).__name__}")

            for idx, rule in enumerate(cloud_rules):
                if not isinstance(rule, dict):
                    raise RuleValidationError(f"Rule #{idx} in '{cloud}' must be a mapping/dict")

                for req in self.REQUIRED_RULE_FIELDS:
                    if req not in rule or rule[req] is None or rule[req] == "":
                        raise RuleValidationError(f"Rule in '{cloud}' (index {idx}) is missing required field '{req}'")

                rule_id = str(rule["id"]).strip()
                if rule_id in seen_ids:
                    raise RuleValidationError(f"Duplicate rule ID detected: '{rule_id}'")
                seen_ids.add(rule_id)

                severity = str(rule.get("severity", "LOW")).upper()
                if severity not in self.VALID_SEVERITIES:
                    raise RuleValidationError(f"Rule '{rule_id}' has invalid severity '{severity}'")

                conditions = rule.get("conditions")
                if not isinstance(conditions, list) or len(conditions) == 0:
                    raise RuleValidationError(f"Rule '{rule_id}' must have a non-empty list of 'conditions'")

                self._validate_conditions_list(rule_id, conditions)

    def _validate_conditions_list(self, rule_id: str, conditions: List[Any]) -> None:
        for cond in conditions:
            if not isinstance(cond, dict) or len(cond) == 0:
                raise RuleValidationError(f"Rule '{rule_id}' contains an empty or non-dict condition: {cond!r}")
            if "any" in cond:
                any_group = cond["any"]
                if not isinstance(any_group, list) or len(any_group) == 0:
                    raise RuleValidationError(f"Rule '{rule_id}' has an invalid 'any' condition block")
                self._validate_conditions_list(rule_id, any_group)
            else:
                for field_key, expected in cond.items():
                    if isinstance(expected, dict):
                        if len(expected) == 0:
                            raise RuleValidationError(
                                f"Rule '{rule_id}' field '{field_key}' has an empty operator dict"
                            )
                        for op, op_val in expected.items():
                            if op not in self.SUPPORTED_OPERATORS:
                                raise RuleValidationError(
                                    f"Rule '{rule_id}' field '{field_key}' uses unsupported operator '{op}'"
                                )
                            if op in ("gt", "gte", "lt", "lte"):
                                if isinstance(op_val, bool) or not isinstance(op_val, (int, float)):
                                    raise RuleValidationError(
                                        f"Rule '{rule_id}' operator '{op}' requires a numeric threshold, got {op_val!r}"
                                    )
                            elif op in ("in", "not_in"):
                                if not isinstance(op_val, (list, tuple, set)):
                                    raise RuleValidationError(
                                        f"Rule '{rule_id}' operator '{op}' requires a list/collection, got {op_val!r}"
                                    )

    def get_rules_for_cloud(self, cloud: str) -> List[Dict[str, Any]]:
        """
        Returns rules for a specific cloud name (aws, azure, gcp)
        """
        cloud = cloud.lower()
        return list(self.rules.get(cloud, []) or [])
