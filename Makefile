.PHONY: env-up env-down run-cli run-server test

# ==============================================================================
# Окружение (Docker)
# ==============================================================================

env-up:
	@docker compose up -d

env-down:
	@docker compose down


# ==============================================================================
# Запуск
# ==============================================================================

# Примеры:
#   make run-cli ARGS="test-config.yaml"
#   make run-cli ARGS="-s test-config.yaml"
#   echo 'server: {debug: true}' | make run-cli ARGS="--stdin"
run-cli:
	@docker exec -i confaudit-env go run cmd/confaudit/main.go $(ARGS)

run-server:
	@docker exec -it confaudit-env go run cmd/server/main.go --config ./config/local.yaml


# ==============================================================================
# Тестирование
# ==============================================================================

test:
	@docker exec -it confaudit-env go test -v ./...
