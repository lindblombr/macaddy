.PHONY: generate build runtime verify check install clean

APP_NAME := Macaddy
APP_BUNDLE := .build/Build/Products/Debug/$(APP_NAME).app
INSTALL_DIR := /Applications
INSTALL_PATH := $(INSTALL_DIR)/$(APP_NAME).app
# Info.plist key that Launch Services uses to dedupe a re-installed bundle.
BUNDLE_ID := com.macaddy.app

generate:
	xcodegen generate

build:
	xcodebuild -project Macaddy.xcodeproj -scheme Macaddy \
		-configuration Debug build CODE_SIGN_IDENTITY="-" \
		-derivedDataPath .build

runtime:
	./runtime/build-caddy.sh

verify:
	./runtime/verify-artifact.sh

check: runtime build verify

# Install the freshly built app into /Applications so it can be launched as a
# normal application. Idempotent: safe to re-run after every `make build`.
#
# Why this is careful about a running instance:
#   * The app supervises a Caddy child. Replacing the bundle under a running
#     instance orphans that child (it keeps the ports), so we quit any running
#     copy first and let it reap its own child before we copy.
#   * Ad-hoc signing means every rebuild changes the code signature. Launch
#     Services caches the old one, which can leave a stale icon or make the
#     new build refuse to launch, so we re-register the installed bundle.
#   * The bundle identifier is stable, so this upgrades in place rather than
#     leaving two copies.
install: build
	@set -eu; \
	if [ ! -d "$(APP_BUNDLE)" ]; then \
		echo "error: $(APP_BUNDLE) not found — run 'make build' first" >&2; \
		exit 1; \
	fi; \
	if pgrep -x "$(APP_NAME)" >/dev/null 2>&1; then \
		echo "==> quitting running $(APP_NAME) so it reaps its Caddy child"; \
		osascript -e 'tell application "$(APP_NAME)" to quit' >/dev/null 2>&1 || true; \
		for i in 1 2 3 4 5 6 7 8 9 10; do \
			pgrep -x "$(APP_NAME)" >/dev/null 2>&1 || break; \
			sleep 0.5; \
		done; \
		if pgrep -x "$(APP_NAME)" >/dev/null 2>&1; then \
			echo "==> still running; sending SIGTERM"; \
			pkill -x "$(APP_NAME)" || true; \
			sleep 1; \
		fi; \
	fi; \
	echo "==> installing to $(INSTALL_PATH)"; \
	rm -rf "$(INSTALL_PATH)"; \
	ditto "$(APP_BUNDLE)" "$(INSTALL_PATH)"; \
	/usr/bin/codesign --verify --deep --strict "$(INSTALL_PATH)" 2>/dev/null \
		&& echo "==> signature verifies" \
		|| echo "==> warning: codesign --verify failed (ad-hoc build?)" >&2; \
	/System/Library/Frameworks/CoreServices.framework/Frameworks/LaunchServices.framework/Support/lsregister \
		-f "$(INSTALL_PATH)" 2>/dev/null || true; \
	touch "$(INSTALL_PATH)"; \
	echo "==> installed $(BUNDLE_ID) -> $(INSTALL_PATH)"; \
	echo "    launch with: open -a $(APP_NAME)"

clean:
	rm -rf .build dist Macaddy.xcodeproj