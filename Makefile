SHELL := /bin/sh
RUST_DIR := rust
GO_DIR := go
STATIC_DIR := $(GO_DIR)/internal/webui/static
RUST_BIN := $(RUST_DIR)/target/release/veriboot-core
GO_BIN := $(GO_DIR)/bin/veriboot-ctl
SEED ?= 2026
SCENARIO ?= healthy-measured-boot
POLICY ?= CLASSIFIED_TOP_SECRET
FLEET_SIZE ?= 16
BIND ?= 127.0.0.1:8666

.PHONY: all build build-rust build-go test test-nostd test-rust test-go check-web fleet-demo remediate-demo sbom policy-check attest verify-ledger serve clean

all: build

build: build-rust build-go

build-rust:
	cd $(RUST_DIR) && cargo build --release

build-go:
	mkdir -p $(GO_DIR)/bin
	cd $(GO_DIR) && CGO_ENABLED=0 go build -trimpath -o bin/veriboot-ctl ./cmd/veriboot-ctl

test-nostd:
	cd $(RUST_DIR) && RUSTFLAGS="-D warnings" cargo check -p tpm2-core --no-default-features
	cd $(RUST_DIR) && RUSTFLAGS="-D warnings" cargo test -p tpm2-core --no-default-features

test-rust: test-nostd
	cd $(RUST_DIR) && RUSTFLAGS="-D warnings" cargo test --workspace --all-targets
	cd $(RUST_DIR) && RUSTFLAGS="-D warnings" cargo test --workspace --doc
	cd $(RUST_DIR) && RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps

test-go: build-rust
	cd $(GO_DIR) && go vet ./...
	cd $(GO_DIR) && VERIBOOT_CORE_BIN="$(CURDIR)/$(RUST_BIN)" go test -race -cover -count=1 ./...

check-web:
	@if command -v node >/dev/null 2>&1; then node --check $(STATIC_DIR)/app.js; else echo "node not found; skipping node --check"; fi
	! grep -nE 'innerHTML|outerHTML|insertAdjacentHTML|document\.write|\beval\s*\(|new\s+Function' $(STATIC_DIR)/app.js
	! grep -nE '\s(style|on[a-z]+)=' $(STATIC_DIR)/index.html
	! grep -nE '\.style\.' $(STATIC_DIR)/app.js
	! grep -nE 'https?://' $(STATIC_DIR)/index.html $(STATIC_DIR)/app.css
	! (grep -nE 'https?://' $(STATIC_DIR)/app.js | grep -v 'http://www.w3.org/2000/svg')
	@test "$$(grep -c 'role="tab"' $(STATIC_DIR)/index.html)" -eq 5
	@test "$$(grep -c 'role="tabpanel"' $(STATIC_DIR)/index.html)" -eq 5
	@if command -v python3 >/dev/null 2>&1; then \
		python3 -c 'import re, pathlib, sys; \
		h = pathlib.Path("$(STATIC_DIR)/index.html").read_text(encoding="utf-8"); \
		j = pathlib.Path("$(STATIC_DIR)/app.js").read_text(encoding="utf-8"); \
		ids = re.findall(r"\bid=\"([^\"]+)\"", h); \
		dupes = sorted({x for x in ids if ids.count(x) > 1}); \
		refs = sorted(set(re.findall(r"byId\(\"([^\"]+)\"\)", j))); \
		miss = [x for x in refs if x not in ids]; \
		ctrl = [x for x in re.findall(r"aria-controls=\"([^\"]+)\"", h) if x not in ids]; \
		lbl = [t for s in re.findall(r"aria-labelledby=\"([^\"]+)\"", h) for t in s.split() if t not in ids]; \
		lfor = [x for x in re.findall(r"<label[^>]*\bfor=\"([^\"]+)\"", h) if x not in ids]; \
		assert not dupes and not miss and not ctrl and not lbl and not lfor, f"dupes={dupes} miss={miss} ctrl={ctrl} lbl={lbl} lfor={lfor}"; \
		print(f"check-web DOM audit PASS: {len(ids)} unique IDs, {len(refs)} JS refs, 5 tabs verified")'; \
	fi

test: test-rust check-web test-go

fleet-demo: build
	./$(GO_BIN) fleet-demo --engine-bin ./$(RUST_BIN) --seed $(SEED) --stress

remediate-demo: build-rust
	./$(RUST_BIN) remediate-demo --seed $(SEED) --policy $(POLICY) --fleet-size $(FLEET_SIZE)

sbom: build-rust
	./$(RUST_BIN) sbom $(SCENARIO) --seed $(SEED)

policy-check: build-rust
	./$(RUST_BIN) policy-check $(SCENARIO) --policy $(POLICY) --seed $(SEED)

attest: build-rust
	./$(RUST_BIN) attest --scenario $(SCENARIO) --seed $(SEED)

verify-ledger: build-rust
	./$(RUST_BIN) verify-ledger

serve: build
	./$(GO_BIN) serve --bind $(BIND) --engine-bin ./$(RUST_BIN)

clean:
	rm -rf $(RUST_DIR)/target $(GO_DIR)/bin *.out $(GO_DIR)/*.out
