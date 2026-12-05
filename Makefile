.PHONY: generate build runtime verify check clean

generate:
	xcodegen generate

build:
	xcodebuild -project MacGateway.xcodeproj -scheme MacGateway \
		-configuration Debug build CODE_SIGN_IDENTITY="-" \
		-derivedDataPath .build

runtime:
	./runtime/build-caddy.sh

verify:
	./runtime/verify-artifact.sh

check: runtime build verify

clean:
	rm -rf .build dist MacGateway.xcodeproj