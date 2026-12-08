APP_NAME := ostabex
DIST_DIR := dist
WIN_TARGET := x86_64-pc-windows-gnu
export PATH := $(HOME)/.cargo/bin:$(PATH)

.PHONY: all audit test linux windows dist setup-cross clean

all: dist

Cargo.lock: Cargo.toml
	@echo "🔒 Generating Cargo.lock..."
	cargo generate-lockfile

audit: Cargo.lock
	@cargo audit --version >/dev/null 2>&1 || { echo >&2 "❌ cargo-audit not found. Install via: cargo install cargo-audit --locked"; exit 1; }
	@echo "🔍 Checking Cargo.lock for vulnerabilities..."
	cargo audit

test: Cargo.lock
	@echo "🧪 Running unit & headless UI regression tests..."
	cargo test --locked

setup-cross:
	rustup target add $(WIN_TARGET)

linux: audit test
	RUSTFLAGS="-C strip=symbols" cargo auditable build --release --locked

windows: audit test
	RUSTFLAGS="-C strip=symbols" cargo auditable build --release --locked --target $(WIN_TARGET)

dist: linux windows
	@mkdir -p $(DIST_DIR)
	@rm -f $(DIST_DIR)/$(APP_NAME)-linux-x86_64 $(DIST_DIR)/$(APP_NAME)-windows-x86_64.exe
	@cp target/release/$(APP_NAME) $(DIST_DIR)/$(APP_NAME)-linux-x86_64
	@cp target/$(WIN_TARGET)/release/$(APP_NAME).exe $(DIST_DIR)/$(APP_NAME)-windows-x86_64.exe
	@echo "🔍 Verifying embedded binary audit data..."
	cargo audit bin $(DIST_DIR)/$(APP_NAME)-linux-x86_64
	cargo audit bin $(DIST_DIR)/$(APP_NAME)-windows-x86_64.exe
	@echo ""
	@echo "✅ Release binaries packaged and audited in ./$(DIST_DIR)/:"
	@ls -lh $(DIST_DIR)

clean:
	cargo clean
	rm -rf $(DIST_DIR)
