from __future__ import annotations

from dataclasses import dataclass

from tech_scan.models import Evidence, FetchResult, Finding
from tech_scan.url_policy import same_site

from .base import Provider
from .builtin_rules import IMPLIED_RULES, RULES
from .builtin_rules.common import (
    Detector,
    Rule,
    _AnyDetector,
    _BodyDetector,
    _ScriptBodyDetector,
)
from .regex_compile import RegexSetMatcher
from .signals import DetectionSignals


THIRD_PARTY_SCRIPT_BODY_MAX_CONFIDENCE = 50


@dataclass(frozen=True, slots=True)
class _BodyStep:
    pattern_id: int
    evidence: str


@dataclass(frozen=True, slots=True)
class _ScriptBodyStep:
    pattern_id: int
    evidence_label: str
    same_site_only: bool


@dataclass(frozen=True, slots=True)
class _CallableStep:
    detector: Detector


_RuleStep = _BodyStep | _ScriptBodyStep | _CallableStep


@dataclass(frozen=True, slots=True)
class _CompiledRule:
    rule: Rule
    steps: tuple[_RuleStep, ...]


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

    def __init__(self) -> None:
        body_patterns: list[tuple[str, bool]] = []
        script_body_patterns: list[tuple[str, bool]] = []

        def flatten(detector: Detector) -> list[_RuleStep]:
            if isinstance(detector, _AnyDetector):
                steps: list[_RuleStep] = []
                for child in detector.detectors:
                    steps.extend(flatten(child))
                return steps
            if isinstance(detector, _BodyDetector):
                pattern_id = len(body_patterns)
                body_patterns.append((detector.pattern, detector.case_sensitive))
                return [_BodyStep(pattern_id=pattern_id, evidence=detector.evidence)]
            if isinstance(detector, _ScriptBodyDetector):
                pattern_id = len(script_body_patterns)
                script_body_patterns.append((detector.pattern, detector.case_sensitive))
                return [
                    _ScriptBodyStep(
                        pattern_id=pattern_id,
                        evidence_label=detector.evidence_label,
                        same_site_only=detector.same_site_only,
                    )
                ]
            return [_CallableStep(detector=detector)]

        self._compiled_rules: tuple[_CompiledRule, ...] = tuple(
            _CompiledRule(rule=rule, steps=tuple(flatten(rule.detect)))
            for rule in RULES
        )
        self._body_matcher = RegexSetMatcher.compile(body_patterns)
        self._script_body_matcher = RegexSetMatcher.compile(script_body_patterns)

    def detect_with_signals(
        self,
        fetch: FetchResult,
        signals: DetectionSignals,
    ) -> list[Finding]:
        findings: dict[tuple[str, str], Finding] = {}
        target_url = fetch.final_url or fetch.url or ""
        body_hits = (
            set(self._body_matcher.match_indices(signals.body_search))
            if signals.body
            else set()
        )
        script_hits: dict[int, list[str]] = {}
        for resource, body_search in signals.script_body_resources:
            matched_ids = self._script_body_matcher.match_indices(body_search)
            if not matched_ids:
                continue
            source_url = resource.final_url or resource.url
            for pattern_id in matched_ids:
                script_hits.setdefault(pattern_id, []).append(source_url)

        for compiled in self._compiled_rules:
            rule = compiled.rule
            evidence: list[Evidence] = []
            for step in compiled.steps:
                if isinstance(step, _BodyStep):
                    if step.pattern_id in body_hits:
                        item = Evidence(source="body", detail=step.evidence)
                        if item not in evidence:
                            evidence.append(item)
                elif isinstance(step, _ScriptBodyStep):
                    urls = script_hits.get(step.pattern_id)
                    if not urls:
                        continue
                    for source_url in urls:
                        if (
                            step.same_site_only
                            and target_url
                            and (
                                not source_url or not same_site(target_url, source_url)
                            )
                        ):
                            continue
                        item = Evidence(
                            source="script_body",
                            detail=step.evidence_label,
                            url=source_url,
                        )
                        if item not in evidence:
                            evidence.append(item)
                else:
                    for item in step.detector(fetch, signals):
                        if item not in evidence:
                            evidence.append(item)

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
                    evidence=evidence,
                )

        self._add_implied_findings(findings)
        return list(findings.values())

    def _add_implied_findings(self, findings: dict[tuple[str, str], Finding]) -> None:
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
