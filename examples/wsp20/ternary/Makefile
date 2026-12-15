PYTHON ?= python3
HEPTA_SOURCE ?=
COMPARISON_SOURCE ?=

.PHONY: build qualify
build:
	$(PYTHON) -B build.py "$(HEPTA_SOURCE)"

qualify: build
	$(PYTHON) -B test.py "$(COMPARISON_SOURCE)"
	$(PYTHON) -B test_data_flow.py "$(COMPARISON_SOURCE)"
