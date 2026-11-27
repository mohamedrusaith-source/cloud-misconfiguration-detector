# rule_engine.py
from typing import List, Dict, Any
from rule_loader import RuleValidationError


class RuleEngine:
    SUPPORTED_OPERATORS = {"eq", "ne", "gt", "gte", "lt", "lte", "in", "not_in", "contains"}

    def __init__(self, rules: List[Dict[str, Any]], validate: bool = True):
        self.rules = rules or []
        if validate and self.rules:
            self._validate_rules(self.rules)

    def _validate_rules(self, rules: List[Dict[str, Any]]) -> None:
        seen_ids = set()
        for idx, rule in enumerate(rules):
            if not isinstance(rule, dict):
                raise RuleValidationError(f"Rule at index {idx} must be a dict")
            rule_id = rule.get("id")
            if not rule_id or not isinstance(rule_id, str):
                raise RuleValidationError(f"Rule at index {idx} is missing a valid string 'id'")
            if rule_id in seen_ids:
                raise RuleValidationError(f"Duplicate rule ID in RuleEngine: '{rule_id}'")
            seen_ids.add(rule_id)

            res_type = rule.get("resource_type") or rule.get("resource")
            if not res_type or not isinstance(res_type, str):
                raise RuleValidationError(f"Rule '{rule_id}' is missing 'resource_type'")

            conditions = rule.get("conditions")
            if not isinstance(conditions, list) or len(conditions) == 0:
                raise RuleValidationError(f"Rule '{rule_id}' must define a non-empty 'conditions' list")
            self._validate_condition_block(rule_id, conditions)

    def _validate_condition_block(self, rule_id: str, conditions: List[Any]) -> None:
        for cond in conditions:
            if not isinstance(cond, dict) or len(cond) == 0:
                raise RuleValidationError(f"Rule '{rule_id}' has malformed condition: {cond!r}")
            if "any" in cond:
                group = cond["any"]
                if not isinstance(group, list) or len(group) == 0:
                    raise RuleValidationError(f"Rule '{rule_id}' has empty or non-list 'any' block")
                self._validate_condition_block(rule_id, group)
            else:
                for key, expected in cond.items():
                    if isinstance(expected, dict):
                        if len(expected) == 0:
                            raise RuleValidationError(f"Rule '{rule_id}' field '{key}' has empty operator mapping")
                        for op, op_val in expected.items():
                            if op not in self.SUPPORTED_OPERATORS:
                                raise RuleValidationError(
                                    f"Rule '{rule_id}' field '{key}' uses unsupported operator '{op}'"
                                )
                            if op in ("gt", "gte", "lt", "lte"):
                                if isinstance(op_val, bool) or not isinstance(op_val, (int, float)):
                                    raise RuleValidationError(
                                        f"Rule '{rule_id}' operator '{op}' requires numeric operand, got {op_val!r}"
                                    )
                            elif op in ("in", "not_in"):
                                if not isinstance(op_val, (list, tuple, set)):
                                    raise RuleValidationError(
                                        f"Rule '{rule_id}' operator '{op}' requires list/set operand, got {op_val!r}"
                                    )

    def evaluate(self, resource_data: dict) -> List[Dict[str, Any]]:
        if not isinstance(resource_data, dict):
            return []

        findings = []

        for rule in self.rules:
            if not self._resource_type_matches(rule, resource_data):
                continue

            if self._conditions_match(rule.get("conditions", []), resource_data):
                findings.append({
                    "rule_id": rule.get("id"),
                    "resource": resource_data.get("resource_name"),
                    "severity": str(rule.get("severity", "LOW")).upper(),
                    "message": rule.get("message") or rule.get("description"),
                    "remediation": rule.get("remediation", "Fix according to rule"),
                })

        return findings

    def _resource_type_matches(self, rule: dict, resource_data: dict) -> bool:
        rule_type = rule.get("resource_type") or rule.get("resource")
        return bool(rule_type) and rule_type == resource_data.get("resource_type")

    def _conditions_match(self, conditions: List[Dict[str, Any]], resource_data: dict) -> bool:
        """
        conditions: list of AND rules.
        Each rule can be:
          key: value
          key: {op: value}
          OR a block:
            any:
              - key: value
              - key: value
        """
        if not conditions:
            return False

        for cond in conditions:
            if not isinstance(cond, dict):
                return False
            # OR group
            if "any" in cond:
                group = cond["any"]
                if not isinstance(group, list) or not any(
                    self._match_single_condition(c, resource_data) for c in group
                ):
                    return False
            else:
                # simple AND condition
                if not self._match_single_condition(cond, resource_data):
                    return False

        return True

    def _match_single_condition(self, cond: dict, resource_data: dict) -> bool:
        """
        Evaluates a single condition dictionary against resource_data.
        - Missing keys or None values in resource_data represent unknown/unverified
          states and never match a misconfiguration condition (unless explicitly checking None).
        - Strictly distinguishes bool from int/float (0 != False and 1 != True).
        - Supports operator dicts: eq, ne, gt, gte, lt, lte, in, not_in, contains.
        """
        if not isinstance(cond, dict) or not cond:
            return False

        for key, expected in cond.items():
            if key not in resource_data:
                return False
            actual = resource_data.get(key)

            # Unknown / unverified state (None) must not trigger false-positive findings
            if actual is None:
                if expected is None:
                    continue
                return False

            if isinstance(expected, dict):
                if not self._evaluate_operators(actual, expected):
                    return False
            else:
                if not self._strict_equals(actual, expected):
                    return False

        return True

    @staticmethod
    def _strict_equals(actual: Any, expected: Any) -> bool:
        # In Python, isinstance(True, int) is True and 0 == False is True.
        # Enforce strict separation between booleans and numbers.
        if isinstance(actual, bool) != isinstance(expected, bool):
            return False
        return actual == expected

    def _evaluate_operators(self, actual: Any, op_dict: Dict[str, Any]) -> bool:
        for op, target in op_dict.items():
            if op not in self.SUPPORTED_OPERATORS:
                raise RuleValidationError(f"Unsupported operator '{op}'")

            if op == "eq":
                if not self._strict_equals(actual, target):
                    return False
            elif op == "ne":
                if self._strict_equals(actual, target):
                    return False
            elif op in ("gt", "gte", "lt", "lte"):
                # Reject boolean values in numeric comparisons
                if isinstance(actual, bool) or isinstance(target, bool):
                    return False
                if not isinstance(actual, (int, float)) or not isinstance(target, (int, float)):
                    return False
                if op == "gt" and not (actual > target):
                    return False
                if op == "gte" and not (actual >= target):
                    return False
                if op == "lt" and not (actual < target):
                    return False
                if op == "lte" and not (actual <= target):
                    return False
            elif op == "in":
                if not isinstance(target, (list, tuple, set)):
                    return False
                if not any(self._strict_equals(actual, item) for item in target):
                    return False
            elif op == "not_in":
                if not isinstance(target, (list, tuple, set)):
                    return False
                if any(self._strict_equals(actual, item) for item in target):
                    return False
            elif op == "contains":
                if isinstance(actual, (list, tuple, set)):
                    if not any(self._strict_equals(item, target) for item in actual):
                        return False
                elif isinstance(actual, str) and isinstance(target, str):
                    if target not in actual:
                        return False
                else:
                    return False

        return True
