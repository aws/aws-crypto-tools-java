SHELL := bash

PORT ?= 8104
# The test server's Smithy model, from an aws-crypto-tools-commons checkout.
MODEL_DIR ?= $(abspath ../../../aws-crypto-tools-commons/dbesdk/test-server/model)

PID_FILE := .server.pid
LOG_FILE := .server.log

.PHONY: help build-server run-server start-server wait-for-server stop-server

help: ## Show this help
	@echo "DB-ESDK TestServer (java-native) make targets"
	@grep -E '^[a-zA-Z0-9_-]+:.*## ' "$(lastword $(MAKEFILE_LIST))" \
		| sort | awk 'BEGIN{FS=":.*## "}{printf "  %-18s %s\n", $$1, $$2}'
	@echo ""
	@echo "  PORT=$(PORT)"
	@echo "  MODEL_DIR=$(MODEL_DIR)"

build-server: ## Build the server
	./gradlew classes -PmodelDir=$(MODEL_DIR)

run-server: ## Run the server in the FOREGROUND on PORT (Ctrl-C to stop)
	./gradlew -q runServer --args=$(PORT) -PmodelDir=$(MODEL_DIR)

start-server: build-server ## Start the server in the BACKGROUND on PORT (writes .server.pid)
	@./gradlew -q runServer --args=$(PORT) -PmodelDir=$(MODEL_DIR) >"$(LOG_FILE)" 2>&1 & echo $$! >"$(PID_FILE)"; \
		echo "started the java-native DB-ESDK test server (pid $$(cat $(PID_FILE))) on port $(PORT)"

wait-for-server: ## Block until the server accepts connections on PORT (120s timeout)
	@for i in $$(seq 1 120); do \
		if nc -z 127.0.0.1 "$(PORT)" 2>/dev/null; then echo "server ready on $(PORT)"; exit 0; fi; \
		sleep 1; \
	done; \
	echo "timed out waiting for port $(PORT)"; [ -f "$(LOG_FILE)" ] && tail -n 40 "$(LOG_FILE)"; exit 1

stop-server: ## Stop the background server and free PORT
	@if [ -f "$(PID_FILE)" ]; then kill "$$(cat $(PID_FILE))" 2>/dev/null || true; rm -f "$(PID_FILE)"; fi; \
		pids=$$(lsof -ti tcp:$(PORT) 2>/dev/null || true); \
		if [ -n "$$pids" ]; then kill $$pids 2>/dev/null || true; fi; \
		echo "stopped server on port $(PORT)"
