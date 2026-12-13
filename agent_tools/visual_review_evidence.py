"""Read-only visual receipt verification through captured source imports."""
from pathlib import Path

from scripts import visual_review


def verify(root: Path | str, receipt: dict) -> list[str]:
    """Recheck retained nested evidence without posting or changing a review."""
    return visual_review.verify_session_evidence(receipt, root=Path(root))
