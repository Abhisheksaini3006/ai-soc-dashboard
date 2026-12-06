"""Feature frequencies belong to the capture used as the reference."""
from collections import Counter


class AlertFeatures:
    def __init__(self, reference):
        self.rules = Counter(row["rule_id"] for row in reference)
        self.descriptions = Counter(row["rule_description"] for row in reference)
        self.events = Counter(row["event_id"] for row in reference if row["event_id"])
        self.max_rule = max(self.rules.values(), default=1)
        self.max_description = max(self.descriptions.values(), default=1)
        self.max_event = max(self.events.values(), default=1)

    def transform(self, row, level):
        rule_frequency = self.rules[row["rule_id"]] / self.max_rule
        description_frequency = self.descriptions[row["rule_description"]] / self.max_description
        rarity = (1 - rule_frequency + 1 - description_frequency) / 2
        event_rarity = 1 - self.events[row["event_id"]] / self.max_event if row["event_id"] else 0.5
        return [level / 16, rarity, event_rarity, 1 - rule_frequency]
