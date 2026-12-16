.PHONY: test demo docker

test:
	PYTHONPATH=src python3 -m unittest discover -s tests -v

demo:
	PYTHONPATH=src python3 -m bastionguard.cli init --seed
	PYTHONPATH=src python3 -m bastionguard.cli serve --port 8080

docker:
	docker compose up --build

pyz:
	python3 -m zipapp src -p "/usr/bin/env python3" -m "bastionguard.cli:main" -o bastionguard.pyz
