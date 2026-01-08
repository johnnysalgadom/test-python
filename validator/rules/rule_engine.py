class RuleEngine:
    def __init__(self, rules):
        """
        rules: list[Rule] desde BD
        """
        self.rules = rules

    def execute(self, findings):
        """
        findings: lista de findings ya detectados por CodeAnalyzer / SQLAnalyzer
                  (dicts o modelos ORM)

        Returns:
          passed_rules: list[Rule]
          failed_rules: list[dict] -> { rule, finding }
        """

        passed = []
        failed = []

        # -------------------------------------------------
        # Indexar findings por rule_code
        # -------------------------------------------------
        findings_by_rule = {}

        for f in findings:
            if isinstance(f, dict):
                rule_code = f.get("rule_id")
            else:
                rule_code = f.rule_id

            if rule_code:
                findings_by_rule[rule_code] = f

        # -------------------------------------------------
        # Evaluar reglas
        # -------------------------------------------------
        for rule in self.rules:
            finding = findings_by_rule.get(rule.rule_code)

            if finding:
                failed.append({
                    "rule": rule,
                    "finding": finding
                })
            else:
                passed.append(rule)

        return passed, failed
