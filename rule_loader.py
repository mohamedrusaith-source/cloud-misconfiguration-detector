# rule_loader.py
import yaml

class RuleLoader:
    def __init__(self, rules_path: str = "rules.yaml"):
        with open(rules_path, "r") as fh:
            self.rules = yaml.safe_load(fh) or {}

    def get_rules_for_cloud(self, cloud: str):
        """
        Returns rules for a specific cloud name (aws, azure, gcp)
        """
        cloud = cloud.lower()
        return self.rules.get(cloud, [])
