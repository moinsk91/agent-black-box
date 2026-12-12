.PHONY: up down logs ps demo demo-up test test-api test-normalizer test-collector test-accounting test-mcp test-demo test-graph test-detection test-incident test-day14 api-shell normalizer-shell collector-shell accounting-shell mcp-shell demo-shell graph-shell detection-shell incident-shell clean

up:
	docker compose up --build

down:
	docker compose down

logs:
	docker compose logs -f

ps:
	docker compose ps

# Run after the stack is healthy. Writes a 14/14 acceptance report to artifacts/.
demo:
	python3 scripts/day14_demo.py

# Convenience target for a fresh local demo.
demo-up:
	docker compose up --build -d
	python3 scripts/day14_demo.py

test: test-api test-normalizer test-collector test-accounting test-mcp test-demo test-graph test-detection test-incident test-day14

test-api:
	docker compose run --rm api pytest -q

test-normalizer:
	docker compose run --rm normalizer pytest -q

test-collector:
	docker compose run --rm collector pytest -q

test-accounting:
	docker compose run --rm accounting-backend pytest -q

test-mcp:
	docker compose run --rm accounting-mcp pytest -q

test-demo:
	docker compose run --rm demo-finance pytest -q

test-graph:
	docker compose run --rm graph-builder pytest -q

test-detection:
	docker compose run --rm detection-engine pytest -q

test-incident:
	docker compose run --rm incident-engine pytest -q

test-day14:
	python3 -m pytest -q scripts/test_day14_demo.py apps/dashboard/test_dashboard_structure.py

api-shell:
	docker compose run --rm api /bin/bash

normalizer-shell:
	docker compose run --rm normalizer /bin/bash

collector-shell:
	docker compose run --rm collector /bin/bash

accounting-shell:
	docker compose run --rm accounting-backend /bin/bash

mcp-shell:
	docker compose run --rm accounting-mcp /bin/bash

demo-shell:
	docker compose run --rm demo-finance /bin/bash

graph-shell:
	docker compose run --rm graph-builder /bin/bash

detection-shell:
	docker compose run --rm detection-engine /bin/bash

incident-shell:
	docker compose run --rm incident-engine /bin/bash

clean:
	docker compose down -v --remove-orphans
