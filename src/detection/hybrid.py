"""Priority and review bands shared by the dashboard and held-out experiment."""

REVIEW = 40
REVIEW_FIRST = 65


def priority_score(scaled_level, anomaly, rarity):
    """Return the dashboard's one-decimal 0–100 review priority."""
    return round(100 * (0.50 * min(scaled_level, 1) + 0.30 * anomaly + 0.20 * rarity), 1)


def triage_band(score):
    if score >= REVIEW_FIRST:
        return "Review first"
    if score >= REVIEW:
        return "Review"
    return "Lower priority"
