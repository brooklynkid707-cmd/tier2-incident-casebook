PY ?= python3

.PHONY: install data reports test demo clean

install: ## install runtime + test deps (pyyaml, pytest)
	$(PY) -m pip install --break-system-packages -r requirements.txt

data: ## regenerate the synthetic evidence + ground truth (committed under cases/)
	$(PY) scripts/generate_evidence.py

reports: ## regenerate the committed per-case report.md + findings.json
	$(PY) scripts/build_outputs.py

test: ## run the full pytest suite
	$(PY) -m pytest -q

demo: ## run the CLI end-to-end against the committed evidence
	$(PY) -m casebook list
	@echo
	$(PY) -m casebook investigate CASE-01
	@echo
	$(PY) -m casebook all
	@echo
	$(PY) -m casebook score CASE-02
	@echo
	$(PY) -m casebook report CASE-03 --out output/CASE-03.report.md

clean:
	rm -rf output/* .pytest_cache
	find . -name __pycache__ -type d -exec rm -rf {} +
	@echo "cleaned (committed evidence and reports are left in place)"
