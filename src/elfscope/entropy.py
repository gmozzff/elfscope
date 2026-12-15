"""Shannon entropy calculation for detecting packed or encrypted binary sections."""

from __future__ import annotations

import math
from collections import Counter

from .models import SectionInfo

HIGH_ENTROPY_THRESHOLD = 7.0


def shannon_entropy(data: bytes) -> float:
    """Calculate Shannon entropy (bits per byte, range 0.0 to 8.0)."""
    if not data:
        return 0.0
    length = len(data)
    counts = Counter(data)
    entropy = 0.0
    for count in counts.values():
        prob = count / length
        entropy -= prob * math.log2(prob)
    return entropy


def annotate_section_entropy(
    data: bytes,
    sections: list[SectionInfo],
    threshold: float = HIGH_ENTROPY_THRESHOLD,
) -> list[SectionInfo]:
    """Return updated SectionInfo objects populated with Shannon entropy."""
    annotated: list[SectionInfo] = []
    for sec in sections:
        if sec.sh_offset >= 0 and sec.sh_size > 0 and sec.sh_offset < len(data):
            chunk = data[sec.sh_offset : min(len(data), sec.sh_offset + sec.sh_size)]
            ent = shannon_entropy(chunk)
        else:
            ent = 0.0
        annotated.append(
            SectionInfo(
                name=sec.name,
                sh_type=sec.sh_type,
                sh_flags=sec.sh_flags,
                sh_addr=sec.sh_addr,
                sh_offset=sec.sh_offset,
                sh_size=sec.sh_size,
                sh_link=sec.sh_link,
                sh_entsize=sec.sh_entsize,
                entropy=ent,
                suspicious_entropy=ent >= threshold and sec.sh_size >= 64,
            )
        )
    return annotated
