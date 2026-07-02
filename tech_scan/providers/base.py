from __future__ import annotations

from tech_scan.models import FetchResult, Finding
from tech_scan.providers.signals import DetectionSignals


class Provider:
    name: str

    def detect(self, fetch: FetchResult) -> list[Finding]:
        return self.detect_with_signals(fetch, DetectionSignals.from_fetch(fetch))

    def detect_with_signals(
        self,
        fetch: FetchResult,
        signals: DetectionSignals,
    ) -> list[Finding]:
        raise NotImplementedError
