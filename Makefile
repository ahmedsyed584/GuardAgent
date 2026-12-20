.PHONY: install test experiments scenarios paper
install:
	pip install -r requirements.txt && pip install -e .
test:
	pytest -q
scenarios:
	python scripts/build_scenarios.py
experiments:
	python experiments/run_experiments.py
paper:
	cd paper && pdflatex guardagent_ieee.tex && pdflatex guardagent_ieee.tex
