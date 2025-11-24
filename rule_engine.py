# rule_engine.py
class RuleEngine:
    def __init__(self, rules):
        self.rules = rules or []

    def evaluate(self, resource_data: dict):
        findings = []

        for rule in self.rules:
            if not self._resource_type_matches(rule, resource_data):
                continue

            if self._conditions_match(rule.get("conditions", []), resource_data):
                findings.append({
                    "rule_id": rule.get("id"),
                    "resource": resource_data.get("resource_name"),
                    "severity": rule.get("severity", "LOW"),
                    "message": rule.get("message") or rule.get("description"),
                    "remediation": rule.get("remediation", "Fix according to rule"),
                })

        return findings

    def _resource_type_matches(self, rule, resource_data):
        rule_type = rule.get("resource_type")
        return rule_type == resource_data.get("resource_type")

    def _conditions_match(self, conditions, resource_data):
        """
        conditions: list of AND rules
        each rule can be:
          key: value
          OR a block:
            any:
              - key: value
              - key: value
        """
        for cond in conditions:
            # OR group
            if "any" in cond:
                group = cond["any"]
                if not any(self._match_single_condition(c, resource_data) for c in group):
                    return False
            else:
                # simple AND condition
                if not self._match_single_condition(cond, resource_data):
                    return False

        return True

    def _match_single_condition(self, cond, resource_data):
        """
        cond example: { "mfa_enabled": false }
        """
        for key, expected in cond.items():
            actual = resource_data.get(key)
            if actual != expected:
                return False
        return True
