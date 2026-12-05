.PHONY: test test-build test-up test-down test-logs test-clean

# Run the full test suite
test: test-build test-up
	@echo "Waiting for tests to complete..."
	@for i in $$(seq 1 180); do \
		if docker logs openvpn-client 2>&1 | grep -q "ALL TESTS PASSED"; then \
			echo "✓ Tests passed!"; \
			$(MAKE) test-down; \
			exit 0; \
		fi; \
		if docker logs openvpn-client 2>&1 | grep -q "FAIL:"; then \
			echo "✗ Tests failed!"; \
			docker logs openvpn-client; \
			$(MAKE) test-down; \
			exit 1; \
		fi; \
		echo "Waiting... ($$i/180)"; \
		sleep 2; \
	done; \
	echo "Timeout waiting for tests"; \
	$(MAKE) test-down; \
	exit 1

# Build test containers
test-build:
	BASE_IMAGE=$(BASE_IMAGE) docker compose build

# Start test containers
test-up:
	docker compose up -d

# Stop and remove test containers
test-down:
	docker compose down -v --remove-orphans

# View logs
test-logs:
	docker compose logs -f

# View server logs only
test-logs-server:
	docker logs -f openvpn-server

# View client logs only
test-logs-client:
	docker logs -f openvpn-client

# Full cleanup
test-clean: test-down
	docker rmi openvpn-install-openvpn-server openvpn-install-openvpn-client 2>/dev/null || true
	docker volume prune -f

# Interactive shell into server container
test-shell-server:
	docker exec -it openvpn-server /bin/bash

# Interactive shell into client container
test-shell-client:
	docker exec -it openvpn-client /bin/bash

# Test specific distributions (same images as the CI matrix)
test-ubuntu-22.04:
	$(MAKE) test BASE_IMAGE=ubuntu:22.04

test-ubuntu-24.04:
	$(MAKE) test BASE_IMAGE=ubuntu:24.04

test-ubuntu-26.04:
	$(MAKE) test BASE_IMAGE=ubuntu:26.04

test-ubuntu-26.10:
	$(MAKE) test BASE_IMAGE=ubuntu:26.10

test-debian-12:
	$(MAKE) test BASE_IMAGE=debian:12

test-debian-13:
	$(MAKE) test BASE_IMAGE=debian:13

test-debian-sid:
	$(MAKE) test BASE_IMAGE=debian:sid

test-fedora-44:
	$(MAKE) test BASE_IMAGE=fedora:44

test-fedora-45:
	$(MAKE) test BASE_IMAGE=fedora:45

test-rocky-8:
	$(MAKE) test BASE_IMAGE=rockylinux/rockylinux:8

test-rocky-9:
	$(MAKE) test BASE_IMAGE=rockylinux/rockylinux:9

test-rocky-10:
	$(MAKE) test BASE_IMAGE=rockylinux/rockylinux:10

test-almalinux-8:
	$(MAKE) test BASE_IMAGE=almalinux:8

test-almalinux-9:
	$(MAKE) test BASE_IMAGE=almalinux:9

test-almalinux-10:
	$(MAKE) test BASE_IMAGE=almalinux:10

test-oracle-8:
	$(MAKE) test BASE_IMAGE=oraclelinux:8

test-oracle-9:
	$(MAKE) test BASE_IMAGE=oraclelinux:9

test-oracle-10:
	$(MAKE) test BASE_IMAGE=oraclelinux:10

test-amazon-2023:
	$(MAKE) test BASE_IMAGE=amazonlinux:2023

test-arch:
	$(MAKE) test BASE_IMAGE=archlinux:latest

test-centos-stream-9:
	$(MAKE) test BASE_IMAGE=quay.io/centos/centos:stream9

test-centos-stream-10:
	$(MAKE) test BASE_IMAGE=quay.io/centos/centos:stream10

test-opensuse-leap:
	$(MAKE) test BASE_IMAGE=opensuse/leap:16.1

test-opensuse-tumbleweed:
	$(MAKE) test BASE_IMAGE=opensuse/tumbleweed

# Test all distributions (runs sequentially)
test-all:
	$(MAKE) test-ubuntu-22.04
	$(MAKE) test-ubuntu-24.04
	$(MAKE) test-ubuntu-26.04
	$(MAKE) test-ubuntu-26.10
	$(MAKE) test-debian-12
	$(MAKE) test-debian-13
	$(MAKE) test-debian-sid
	$(MAKE) test-fedora-44
	$(MAKE) test-fedora-45
	$(MAKE) test-rocky-8
	$(MAKE) test-rocky-9
	$(MAKE) test-rocky-10
	$(MAKE) test-almalinux-8
	$(MAKE) test-almalinux-9
	$(MAKE) test-almalinux-10
	$(MAKE) test-oracle-8
	$(MAKE) test-oracle-9
	$(MAKE) test-oracle-10
	$(MAKE) test-amazon-2023
	$(MAKE) test-arch
	$(MAKE) test-centos-stream-9
	$(MAKE) test-centos-stream-10
	$(MAKE) test-opensuse-leap
	$(MAKE) test-opensuse-tumbleweed
