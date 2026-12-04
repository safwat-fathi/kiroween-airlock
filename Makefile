export DEVELOPER_DIR ?= /Library/Developer/CommandLineTools

BIN ?= $(HOME)/.local/bin
DATA ?= $(HOME)/.local/share/airlock
SIZE_GB ?= 6
PKGS ?= git ripgrep bash grep findutils diffutils nodejs npm python3 py3-pip composer php85-dom php85-xml php85-simplexml php85-xmlwriter php85-tokenizer php85-fileinfo php85-ctype php85-pdo php85-session php85-intl

.PHONY: airlock init kernel initramfs rootfs agent-stage opencode-stage install test

airlock:
	mkdir -p bin
	go build -o bin/airlock ./cmd/airlock
	codesign --force --entitlements vz.entitlements -s - bin/airlock

init:
	mkdir -p image/cache
	GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go build -o image/cache/init ./cmd/airlock-init

kernel:
	mkdir -p image/cache
	python3 image/fetch-kernel.py

initramfs: init kernel
	sh image/build-initramfs.sh

opencode-stage:
	sh image/stage-opencode.sh

agent-stage: opencode-stage
	sh image/stage-agent.sh

rootfs: initramfs agent-stage
	sh image/fetch-pnpm.sh
	python3 image/build-rootfs.py \
		--size-gb $(SIZE_GB) \
		$(foreach p,$(PKGS),--pkg $(p)) \
		--extra image/cache/pnpm/pnpm /usr/local/bin/pnpm \
		--extra image/cache/agent/node_modules/.pnpm/@anthropic-ai+claude-code-linux-arm64-musl@*/node_modules/@anthropic-ai/claude-code-linux-arm64-musl/claude /usr/local/bin/claude \
		--extra image/cache/opencode/node_modules/.pnpm/opencode-linux-arm64-musl@*/node_modules/opencode-linux-arm64-musl/bin/opencode /usr/local/bin/opencode \
		--extra testdata/bench /fixture \
		--extra image/bench.sh /bench.sh

install: airlock initramfs
	mkdir -p $(BIN) $(DATA)
	/bin/cp bin/airlock $(BIN)/airlock
	codesign --force --entitlements vz.entitlements -s - $(BIN)/airlock
	for f in Image initramfs.gz rootfs.img; do \
		if [ -f image/cache/$$f ]; then \
			/bin/cp -c image/cache/$$f $(DATA)/$$f 2>/dev/null || /bin/cp image/cache/$$f $(DATA)/$$f; \
		fi; \
	done

test:
	go vet ./...
	GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go vet ./cmd/airlock-init ./internal/proto
	go test -race ./...
	python3 -B -W ignore::ResourceWarning -m unittest discover -s image -p 'test_*.py'
	python3 -B -m unittest discover -s scripts -p 'test_*.py'
