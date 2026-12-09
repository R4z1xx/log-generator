# Convenience wrappers around docker compose. `make help` lists targets.
COMPOSE ?= docker compose
RUN      = $(COMPOSE) run --rm generator

.DEFAULT_GOAL := help
.PHONY: help env build test validate up up-sink up-ids up-all down logs ps list inventory identity new-identity fetch scenario sample samples clean

help: ## show this help
	@grep -E '^[a-z-]+:.*?## ' $(MAKEFILE_LIST) | awk -F':.*?## ' '{printf "  \033[36m%-12s\033[0m %s\n", $$1, $$2}'

env: ## create .env from .env.example (keeps an existing one)
	@test -f .env || { cp .env.example .env; echo "created .env"; }

build: env ## build images
	$(COMPOSE) --profile sink --profile ids build

test: ## run unit tests + config validation in the test image
	docker build --target test -t loggen:test .

validate: env ## render every template and dry-run every scenario
	$(RUN) validate

up: env ## generator only (files in ./output/logs)
	$(COMPOSE) up -d --build

up-sink: env ## generator + local syslog sink (./output/sink); needs SYSLOG_ENABLED=true
	$(COMPOSE) --profile sink up -d --build

up-ids: env ## generator + Suricata (needs LOGGEN_PCAP=true)
	$(COMPOSE) --profile ids up -d --build

up-all: env ## everything
	$(COMPOSE) --profile sink --profile ids up -d --build

down: ## stop everything
	$(COMPOSE) --profile sink --profile ids down

logs: ## follow generator logs
	$(COMPOSE) logs -f generator

ps: ## container status
	$(COMPOSE) --profile sink --profile ids ps

list: env ## list sources, scenarios, datasets
	$(RUN) list

inventory: env ## print the fake company
	$(RUN) inventory

identity: env ## show this instance's company (name, code, domains)
	$(RUN) identity

new-identity: env ## pick a new random company (logs then use the new names)
	$(RUN) identity --new
	$(COMPOSE) restart generator 2>/dev/null || true

fetch: env ## download attack datasets into the cache volume
	$(RUN) fetch

scenario: env ## run one scenario now: make scenario NAME=phishing_macro_c2 [FAST=1]
	@test -n "$(NAME)" || { echo "usage: make scenario NAME=<scenario> [FAST=1]"; exit 2; }
	$(COMPOSE) exec generator loggen scenario $(NAME) $(if $(FAST),--fast,)

sample: env ## print sample events: make sample SOURCE=fortigate [N=5]
	@test -n "$(SOURCE)" || { echo "usage: make sample SOURCE=<source> [N=5]"; exit 2; }
	$(RUN) sample $(SOURCE) -n $(or $(N),5)

samples: env ## regenerate ./samples (fixed company and seed: identical output every time)
	mkdir -p samples
	$(COMPOSE) run --rm --no-deps -v $(CURDIR)/samples:/samples -e LOGGEN_COMPANY="Hexent Logistics" \
		-e LOGGEN_WINDOWS_FORMAT=xml generator --seed 1337 samples --out /samples

clean: down ## stop and delete generated output + volumes
	$(COMPOSE) --profile sink --profile ids down -v
	rm -rf output/logs output/sink output/suricata
