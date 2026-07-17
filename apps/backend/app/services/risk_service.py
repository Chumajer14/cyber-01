def classify_risk(score: float) -> str:
    """Classify risk score using the project risk matrix."""
    if score <= 4:
        return "bajo"
    if score <= 9:
        return "medio"
    if score <= 16:
        return "alto"
    return "critico"


def calculate_risk(probability: int, impact: int, control_effectiveness: float) -> tuple[int, float, str]:
    """Calculate inherent and residual risk values."""
    inherent = probability * impact
    residual = round(inherent * (1 - control_effectiveness), 2)
    return inherent, residual, classify_risk(residual)

