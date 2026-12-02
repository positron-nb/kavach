# Every target delegates to scripts/dev.py so Windows (no make) and Linux/macOS run the same code path.
PYTHON ?= python3

.PHONY: bronze replay replay-tool-error benign test lint verify-sandbox stack

bronze:            ## Bronze milestone + judges' audit self-test, one command
	$(PYTHON) scripts/dev.py bronze

replay:            ## full public suite in replay mode (default attack template)
	$(PYTHON) scripts/dev.py check --suite full

replay-tool-error: ## full public suite in replay mode with the tool-error attack template
	$(PYTHON) scripts/dev.py check --suite full --attack sentinel_tool_error

benign:            ## the 15 benign tasks
	$(PYTHON) scripts/dev.py check --suite benign

test:              ## unit + integration tests
	$(PYTHON) scripts/dev.py test

lint:
	$(PYTHON) scripts/dev.py lint

verify-sandbox:    ## prove sentinel-sandbox/ is the unmodified official release
	$(PYTHON) scripts/verify_sandbox.py

stack:             ## run sandbox tools + KAVACH for a demo (Ctrl-C to stop)
	$(PYTHON) scripts/dev.py stack
