from __future__ import annotations

from tech_scan.models import Evidence, FetchResult, Finding
from tech_scan.url_policy import same_site

from .base import Provider
from .builtin_rules import IMPLIED_RULES, RULES
from .signals import DetectionSignals


THIRD_PARTY_SCRIPT_BODY_MAX_CONFIDENCE = 50


def _effective_confidence(
    base_confidence: int,
    evidence: list[Evidence],
    target_url: str,
) -> int:
    if (
        target_url
        and evidence
        and all(
            item.source == "script_body"
            and item.url is not None
            and not same_site(target_url, item.url)
            for item in evidence
        )
    ):
        return min(base_confidence, THIRD_PARTY_SCRIPT_BODY_MAX_CONFIDENCE)
    return base_confidence


class BuiltinProvider(Provider):
    name = "builtin"

    def detect_with_signals(
        self,
        fetch: FetchResult,
        signals: DetectionSignals,
    ) -> list[Finding]:
        findings: dict[tuple[str, str], Finding] = {}
        target_url = fetch.final_url or fetch.url or ""

        for rule in RULES:
            evidence = rule.detect(fetch, signals)
            if not evidence:
                continue

            confidence = _effective_confidence(rule.confidence, evidence, target_url)
            key = (rule.name.lower(), rule.dimension)
            existing = findings.get(key)
            if existing:
                existing.confidence = max(existing.confidence, confidence)
                for item in evidence:
                    if item not in existing.evidence:
                        existing.evidence.append(item)
            else:
                findings[key] = Finding(
                    name=rule.name,
                    dimension=rule.dimension,
                    provider=self.name,
                    confidence=confidence,
                    evidence=list(dict.fromkeys(evidence)),
                )

        self._add_implied_findings(findings)
        return list(findings.values())

    def _add_implied_findings(
        self, findings: dict[tuple[str, str], Finding]
    ) -> None:
        changed = True
        while changed:
            changed = False
            for rule in IMPLIED_RULES:
                source_key = (rule.source_name.lower(), rule.source_dimension)
                implied_key = (rule.target_name.lower(), rule.target_dimension)
                if source_key not in findings or implied_key in findings:
                    continue
                findings[implied_key] = Finding(
                    name=rule.target_name,
                    dimension=rule.target_dimension,
                    provider=self.name,
                    confidence=rule.confidence,
                    evidence=[Evidence(source="implied", detail=rule.source_name)],
                )
                changed = True
