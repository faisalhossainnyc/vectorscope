.PHONY: setup ingest serve test eval lint clean help

help:
	@echo "Usage:"
	@echo "  make setup    Create venv and install dependencies"
	@echo "  make ingest   Download data and build the vector index"
	@echo "  make serve    Start the FastAPI server (http://localhost:8000)"
	@echo "  make test     Run the test suite"
	@echo "  make eval     Score retrieval quality (recall@1/3/5)"
	@echo "  make lint     Run ruff linter"
	@echo "  make clean    Remove __pycache__ and .pytest_cache"

setup:
	python3 -m venv .venv
	.venv/bin/pip install --upgrade pip
	.venv/bin/pip install -r requirements.txt
	.venv/bin/pip install -r requirements-dev.txt

ingest:
	python main.py ingest

serve:
	.venv/bin/uvicorn src.api:app --reload --host 0.0.0.0 --port 8000

test:
	.venv/bin/pytest tests/ -v

eval:
	.venv/bin/python scripts/eval.py --k 1 3 5 --verbose

lint:
	.venv/bin/ruff check src/ scripts/ main.py

clean:
	find . -type d -name "__pycache__" -not -path "./.venv/*" | xargs rm -rf
	rm -rf .pytest_cache
