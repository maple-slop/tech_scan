UV ?= uv

.PHONY: format test compile check clean help smoke-browser

format:
	$(UV) format

test:
	$(UV) run python -m unittest discover -s tests

compile:
	$(UV) run python -m compileall tech_scan tests

check: format test compile

clean:
	rm -rf \
		build \
		dist \
		.pytest_cache \
		.mypy_cache \
		.ruff_cache \
		tech_scan.egg-info \
		tech_scan/__pycache__ \
		tech_scan/fetchers/__pycache__ \
		tech_scan/fetchers/data/__pycache__ \
		tech_scan/fetchers/data/adblock/__pycache__ \
		tech_scan/fetchers/data/ubol/__pycache__ \
		tech_scan/providers/__pycache__ \
		tech_scan/providers/builtin_rules/__pycache__ \
		tech_scan/providers/data/__pycache__ \
		tech_scan/providers/data/wappalyzergo/__pycache__ \
		tests/__pycache__

help:
	$(UV) run -m tech_scan --help

smoke-browser:
	CHROMIUM_PATH=/usr/bin/chromium \
		$(UV) run -m tech_scan scan --mode browser --output jsonl --cache refresh
