# Notification and Alert Management (service 8) - owner: Farid Abi Doumit
# Run these targets from this directory. To choose another Python, use: make test PYTHON=path/to/python

ifeq ($(OS),Windows_NT)
PYTHON ?= python
else
PYTHON ?= python3
endif

HOST_PORT ?= 5108
CONTAINER_PORT := 8008
IMAGE := sprint2-notifications
CONTAINER := sprint2-notifications-standalone
NETWORK := sprint2-standalone
VOLUME := sprint2-standalone-data
TASKS := $(PYTHON) ../_shared/tasks.py

.DEFAULT_GOAL := help
.PHONY: help install build test coverage package profile run clean \
	docker-build docker-run docker-status docker-logs docker-stop docker-start docker-remove

help: ## Show this list
	@$(TASKS) help

install: ## Install the runtime and development dependencies
	$(PYTHON) -m pip install -r ../../requirements-dev.txt

build: ## Run the full PyBuilder build: test, package, and create a wheel
	$(TASKS) pyb

test: ## Run this service's tests
	$(TASKS) test

coverage: ## Run the tests and report code coverage (details in htmlcov)
	$(TASKS) coverage

package: ## Package the service with PyBuilder without running the tests
	$(TASKS) pyb clean publish -x run_unit_tests

profile: ## Compare performance before and after the optimization
	$(TASKS) profile

run: ## Run only this service on HOST_PORT, without Docker
	$(TASKS) serve $(HOST_PORT)

clean: ## Remove generated files
	$(TASKS) clean

docker-build: ## Build the Docker image
	docker build -f Dockerfile -t $(IMAGE) ../..

docker-run: ## Start a standalone container with persistent data
	docker network inspect --format "Using network {{.Name}}" $(NETWORK) || docker network create $(NETWORK)
	docker run -d --name $(CONTAINER) --network $(NETWORK) -p 127.0.0.1:$(HOST_PORT):$(CONTAINER_PORT) -v $(VOLUME):/data -e NOTIFICATION_PROVIDER_ENABLED -e NOTIFICATION_PROVIDER_URL -e NOTIFICATION_PROVIDER_TOKEN $(IMAGE)

docker-status: ## Show the container's status, health, and ports
	docker ps -a --filter "name=$(CONTAINER)"

docker-logs: ## Show the container's logs
	docker logs $(CONTAINER)

docker-stop: ## Stop the container
	docker stop $(CONTAINER)

docker-start: ## Start the stopped container again
	docker start $(CONTAINER)

docker-remove: ## Remove the container but keep its data volume
	docker rm -f $(CONTAINER)
