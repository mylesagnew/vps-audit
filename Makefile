# Developer shortcuts. CI runs the same commands (.github/workflows/lint.yml).
SCRIPT := scripts/vps-audit.sh
SHFMT_FLAGS := -i 4 -ci -bn

.PHONY: check lint fmt fmt-check test container

check: lint fmt-check test

lint:
	bash -n $(SCRIPT)
	shellcheck -S style $(SCRIPT)
	shellcheck -S warning -e SC1090,SC2034 tests/bats/*.bats

fmt:
	shfmt -w $(SHFMT_FLAGS) $(SCRIPT)

fmt-check:
	shfmt -d $(SHFMT_FLAGS) $(SCRIPT)

test:
	bats tests/bats

# Test suite + full audit inside a disposable Ubuntu container (repo mounted
# read-only). Exit 1 from the audit means findings, not failure.
container:
	docker run --rm -v "$(CURDIR):/work:ro" -w /work ubuntu:24.04 bash -c '\
		apt-get update -qq >/dev/null && \
		DEBIAN_FRONTEND=noninteractive apt-get install -y -qq bats python3 iproute2 procps openssh-server >/dev/null && \
		bats tests/bats && { bash $(SCRIPT) --no-report || [ $$? -le 1 ]; }'
