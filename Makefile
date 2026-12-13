.PHONY: test lint

lint:
	ruff check src tests

test:
	pytest -q
