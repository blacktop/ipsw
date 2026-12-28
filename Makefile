REPO=blacktop
NAME=ipsw
CUR_VERSION=$(shell git describe --tags --abbrev=0 2>/dev/null || echo "dev")
CUR_COMMIT=$(shell git rev-parse --short HEAD)
LOCAL_VERSION=$(shell go tool svu --tag.pattern 'v3.1.*' current)
NEXT_VERSION=$(shell go tool svu --tag.pattern 'v3.1.*' patch)

.PHONY: build-deps
build-deps: ## Install the build dependencies
	@echo " > Installing build deps"
	brew install gh go git goreleaser zig unicorn libusb

.PHONY: dev-deps
dev-deps: ## Install the dev dependencies
	@echo " > Installing Go dev tools"
	@go mod download
	@go install github.com/goreleaser/goreleaser@latest
	@go install golang.org/x/perf/cmd/benchstat@latest
	@go install golang.org/x/tools/cmd/goimports@latest

.PHONY: x86-brew
x86-brew: ## Install the x86_64 homebrew on Apple Silicon
	mkdir /tmp/homebrew
	cd /tmp; curl -L https://github.com/Homebrew/brew/tarball/master | tar xz --strip 1 -C homebrew
	sudo mv /tmp/homebrew /usr/local/homebrew
	arch -x86_64 /usr/local/homebrew/bin/brew install unicorn libusb

.PHONY: setup
setup: build-deps dev-deps ## Install all the build and dev dependencies

.PHONY: _require-sandbox
_require-sandbox:
	@test -d pkg/sandbox || { \
	  echo "ERROR: pkg/sandbox/ is closed-source and not present in public clones."; \
	  echo "       Targets requiring it: snapshot, dry_release, release, release-minor, docs."; \
	  echo "       Public users: use 'make build' or 'go build ./cmd/ipsw'."; \
	  exit 1; \
	}

# GoReleaser links prebuilt offline-engine archives; IPSW_FP_MANIFEST names their manifest.
IPSW_FP_MANIFEST ?= $(HOME)/Developer/Data/ipsw/engine/current/manifest.json
export IPSW_FP_REPLAY ?= $(HOME)/Developer/Data/ipsw/replay.json
GORELEASER := hack/goreleaser/with-engine run "$(IPSW_FP_MANIFEST)" goreleaser

.PHONY: _require-engine
_require-engine:
	@hack/goreleaser/with-engine run "$(IPSW_FP_MANIFEST)" true

.PHONY: test-engine
test-engine: _require-sandbox _require-engine ## Decrypt the IPSW_FP_REPLAY fixture with each offline-engine build
	@hack/goreleaser/test-engine check
	@echo " > Building offline-engine targets"
	@GOROOT=$(shell go env GOROOT) $(GORELEASER) build --id darwin_build --id darwin_extras_build --id linux_build --clean --timeout 60m --snapshot
	@echo " > Testing offline-engine builds"
	@hack/goreleaser/test-engine run dist

.PHONY: dry_release
dry_release: _require-sandbox _require-engine ## Run goreleaser without releasing/pushing artifacts to github
	@echo " > Creating Pre-release Build ${NEXT_VERSION}"
	@GOROOT=$(shell go env GOROOT) $(GORELEASER) build --id darwin_extras_build --clean --timeout 60m --snapshot --single-target --output dist/ipsw

.PHONY: snapshot
snapshot: _require-sandbox _require-engine ## Run goreleaser snapshot
	@echo " > Creating Snapshot ${NEXT_VERSION}"
	@GOROOT=$(shell go env GOROOT) $(GORELEASER) --clean --timeout 60m --snapshot

# pkg/ext/release/release.sh drives GoReleaser: build holds the binaries and publish ships them.
RELEASE := env -u IPSW_FP_MANIFEST pkg/ext/release/release.sh
RELEASE_MANIFEST = $(dir $(IPSW_FP_MANIFEST))release-manifest.json
BUMP ?= patch
# A tag already at HEAD is a release that stopped before its push.
RELEASE_TAG = $(or $(shell git tag --list 'v3.1.*' --points-at HEAD --sort=v:refname | tail -n 1),$(shell go tool svu --tag.pattern 'v3.1.*' $(BUMP)))

.PHONY: release
release: _require-sandbox _require-engine ## Build, test and publish the NEXT_VERSION release
	@hack/goreleaser/test-engine check
	@docker info >/dev/null 2>&1 || { \
	  echo "ERROR: start Docker; the release tests the Linux builds in a container."; \
	  exit 1; \
	}
	@tag=$(RELEASE_TAG); echo " > Creating Release $$tag"; \
	python3 -c 'import json, pathlib, sys; s = json.loads(pathlib.Path(sys.argv[1]).read_text("utf-8")).get("source"); print(" > Release manifest:", ", ".join(f"{k}={str(v)[:8]}" for k, v in sorted(s.items()))) if isinstance(s, dict) and s else None' "$(RELEASE_MANIFEST)" && \
	$(RELEASE) build $$tag "$(RELEASE_MANIFEST)" && \
	hack/goreleaser/test-engine run dist && \
	$(RELEASE) publish $$tag "$(RELEASE_MANIFEST)"
	@hack/make/portfile ../ports

.PHONY: release-minor
release-minor: BUMP=minor
release-minor: release ## Build, test and publish a new minor semver release

.PHONY: destroy
destroy: ## Remove release from the CUR_VERSION
	@echo " > Deleting Release ${LOCAL_VERSION}"
	rm -rf dist
	git tag -d ${LOCAL_VERSION}
	git push origin :refs/tags/${LOCAL_VERSION}

build: ## Build ipsw
	@echo " > Building ipsw"
	@go mod download
	@CGO_ENABLED=1 go build -ldflags "-s -w -X github.com/blacktop/ipsw/cmd/ipsw/cmd.AppVersion=$(CUR_VERSION) -X github.com/blacktop/ipsw/cmd/ipsw/cmd.AppBuildCommit=$(CUR_COMMIT)" ./cmd/ipsw

.PHONY: build-ios
build-ios: ## Build ipsw for iOS
	@echo " > Building ipsw"
	@go mod download
	@CGO_ENABLED=1 GOOS=ios GOARCH=arm64 CC=$(shell go env GOROOT)/misc/ios/clangwrap.sh go build -ldflags "-s -w -X github.com/blacktop/ipsw/cmd/ipsw/cmd.AppVersion=$(CUR_VERSION) -X github.com/blacktop/ipsw/cmd/ipsw/cmd.AppBuildCommit==$(CUR_COMMIT)" ./cmd/ipsw
	@codesign --entitlements hack/make/data/ent.plist -s - -f ipsw

.PHONY: build-linux
build-linux: ## Build ipsw (linux)
	@echo " > Building ipsw (linux)"
	@go mod download
	@CGO_ENABLED=1 GOOS=linux GOARCH=arm64 CC='zig cc -target aarch64-linux-musl' CXX='zig c++ -target aarch64-linux-musl' go build -ldflags "-s -w -X github.com/blacktop/ipsw/cmd/ipsw/cmd.AppVersion=$(CUR_VERSION) -X github.com/blacktop/ipsw/cmd/ipsw/cmd.AppBuildCommit=$(CUR_COMMIT)" ./cmd/ipsw
	@echo " > Building ipswd (linux)"
	@CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -ldflags "-s -w --X github.com/blacktop/ipsw/api/types.BuildVersion=$(CUR_VERSION) -X github.com/blacktop/ipsw/api/types.BuildTime=$(date -u +%Y%m%d)" ./cmd/ipswd

.PHONY: docs
docs: _require-sandbox ## Build the cli docs
	@echo " > Updating CLI Docs"
	go generate ./...
	hack/make/docs

.PHONY: docs-search
docs-search: ## Build/Update the docs search index
	@echo " > 🕸️ Crawling Docs 🕸️"
	@http -a ${CRAWLER_USER_ID}:${CRAWLER_API_KEY} POST "https://crawler.algolia.com/api/1/crawlers/${CRAWLER_ID}/reindex"

.PHONY: test-docs
test-docs: ## Start local server hosting docusaurus docs
	@echo " > Testing Docs"
	cd www; pnpm start

.PHONY: update_mod
update_mod: ## Update go.mod file
	@echo " > Updating go.mod"
	rm go.sum || true
	# go list -f '{{if not (or .Main .Indirect)}}{{.Path}}{{end}}' -m all | xargs --no-run-if-empty go get
	go mod download
	go mod tidy

.PHONY: update_devs
update_devs: ## Parse Xcode database for new devices
	@echo " > Updating device_traits.json"
	go run ./cmd/ipsw/main.go device-list-gen pkg/xcode/data/device_traits.json

FSC_FLAGS ?=

.PHONY: update_fcs_keys
update_fcs_keys: ## Scrape the iPhoneWiki for AES keys
	@echo " > Updating fcs-keys.json"
	CGO_ENABLED=1 go run ./cmd/ipsw/main.go dl appledb --os iOS $(FSC_FLAGS) --fcs-keys-json --output pkg/aea/data/ --confirm
	@CGO_ENABLED=1 go run ./cmd/ipsw/main.go dl appledb --os macOS $(FSC_FLAGS) --fcs-keys-json --output pkg/aea/data/ --confirm
	@CGO_ENABLED=1 go run ./cmd/ipsw/main.go dl appledb --os visionOS $(FSC_FLAGS) --fcs-keys-json --output pkg/aea/data/ --confirm
	@hack/make/json_mini

.PHONY: update_fcs_keys_rc
update_fcs_keys_rc: FSC_FLAGS=--rc --latest ## Scrape the iPhoneWiki for AES keys
update_fcs_keys_rc: update_fcs_keys ## Scrape the iPhoneWiki for AES keys

.PHONY: update_fcs_keys_beta
update_fcs_keys_beta: FSC_FLAGS=--beta --latest ## Scrape the iPhoneWiki for AES keys
update_fcs_keys_beta: update_fcs_keys ## Scrape the iPhoneWiki for AES keys

FCS_IOS_BUILD ?= $(shell go run ./cmd/ipsw dl ota --show-latest-build --device iPhone17,1 --platform ios)
FCS_MOS_BUILD ?= $(shell go run ./cmd/ipsw dl ota --show-latest-build --device Mac14,7 --platform macos)
FCS_VOS_BUILD ?= $(shell go run ./cmd/ipsw dl ota --show-latest-build --device RealityDevice14,1 --platform visionos)

.PHONY: update_fcs_keys_release
update_fcs_keys_release: ## Scrape the iPhoneWiki for AES keys
	@echo " > Updating fcs-keys.json"
	@test -n "$(strip $(FCS_IOS_BUILD))" || (echo "ERROR: FCS_IOS_BUILD is empty" >&2; exit 1)
	@test -n "$(strip $(FCS_MOS_BUILD))" || (echo "ERROR: FCS_MOS_BUILD is empty" >&2; exit 1)
	@test -n "$(strip $(FCS_VOS_BUILD))" || (echo "ERROR: FCS_VOS_BUILD is empty" >&2; exit 1)
	@printf '%s' "$(FCS_IOS_BUILD)" | grep -Eq '^[0-9A-Za-z]+$$' || (echo "ERROR: FCS_IOS_BUILD is not a valid build ID: $(FCS_IOS_BUILD)" >&2; exit 1)
	@printf '%s' "$(FCS_MOS_BUILD)" | grep -Eq '^[0-9A-Za-z]+$$' || (echo "ERROR: FCS_MOS_BUILD is not a valid build ID: $(FCS_MOS_BUILD)" >&2; exit 1)
	@printf '%s' "$(FCS_VOS_BUILD)" | grep -Eq '^[0-9A-Za-z]+$$' || (echo "ERROR: FCS_VOS_BUILD is not a valid build ID: $(FCS_VOS_BUILD)" >&2; exit 1)
	@CGO_ENABLED=1 go run ./cmd/ipsw/main.go  dl appledb --os iOS --build "$(FCS_IOS_BUILD)" --fcs-keys-json --output pkg/aea/data/ --confirm
	@CGO_ENABLED=1 go run ./cmd/ipsw/main.go  dl appledb --os macOS --build "$(FCS_MOS_BUILD)" --fcs-keys-json --output pkg/aea/data/ --confirm
	@CGO_ENABLED=1 go run ./cmd/ipsw/main.go  dl appledb --os visionOS --build "$(FCS_VOS_BUILD)" --fcs-keys-json --output pkg/aea/data/ --confirm
	@hack/make/json_mini

.PHONY: update_frida
update_frida: ## Updates the frida-core-devkits used in the frida cmd
	@echo " > Updating frida-core-devkits"
	@hack/make/frida-deps

.PHONY: update_proxy
update_proxy: ## Update the proxy pkgs
	@echo " > Updating proxy list"
	@GOPROXY=${IPSW_GO_PROXY} go mod download all
	@GOPROXY=${IPSW_GO_PROXY} go mod tidy

.PHONY: work-macho
work-macho: ## Work on go-macho package
	@echo " > Working on go-macho package"
	@go work init || true
	@go work use . ../go-macho
	@go work use . ../go-dwarf

.PHONY: work-apfs
work-apfs: ## Work on go-apfs package
	@echo " > Working on go-apfs package"
	@go work init || true
	@go work use . ../go-apfs

.PHONY: work-term
work-term: ## Work on go-termimg package
	@echo " > Working on go-termimg package"
	@go work init || true
	@go work use . ../go-termimg

.PHONY: docker
docker: ## Build docker image
	@echo " > Building Docker Image"
	docker build --build-arg VERSION=$(NEXT_VERSION) -t $(REPO)/$(NAME):$(NEXT_VERSION) .

.PHONY: docker-daemon
docker-daemon: ## Build daemon docker image
	@echo " > Building Docker Image"
	docker build --build-arg VERSION=$(NEXT_VERSION) -t $(REPO)/$(NAME)-daemon:$(NEXT_VERSION) -f Dockerfile.daemon .

.PHONY: docker-tag
docker-tag: docker ## Tag docker image
	docker tag $(REPO)/$(NAME):$(NEXT_VERSION) docker.pkg.github.com/blacktop/ipsw/$(NAME):$(NEXT_VERSION)

.PHONY: docker-ssh
docker-ssh: ## SSH into docker image
	@docker run --init -it --rm --device /dev/fuse --cap-add SYS_ADMIN --mount type=tmpfs,destination=/app -v `pwd`/test-caches/ipsws:/data --entrypoint=bash $(REPO)/$(NAME):$(NEXT_VERSION)

.PHONY: docker-push
docker-push: docker-tag ## Push docker image to github
	docker push docker.pkg.github.com/blacktop/ipsw/$(NAME):$(NEXT_VERSION)

.PHONY: docker-test
docker-test: ## Run docker test
	@echo " > Testing Docker Image"
	docker run --init -it --rm --device /dev/fuse --cap-add=SYS_ADMIN -v `pwd`:/data $(REPO)/$(NAME):$(NEXT_VERSION) -V extract --dyld /data/iPhone12_1_13.2.3_17B111_Restore.ipsw

.PHONY: fmt
fmt: ## Format code
	@echo " > Formatting code"
	@gofmt -w -r 'interface{} -> any' .
	@goimports -w .
	@gofmt -w -s .
	@go mod tidy
	@go fix ./...

clean: ## Clean up artifacts
	@echo " > Cleaning"
	rm *.tar || true
	rm *.ipsw || true
	rm kernelcache.release.* || true
	rm -rf dist

# Absolutely awesome: http://marmelab.com/blog/2016/02/29/auto-documented-makefile.html
help:
	@grep -E '^[a-zA-Z_-]+:.*?## .*$$' $(MAKEFILE_LIST) | awk 'BEGIN {FS = ":.*?## "}; {printf "\033[36m%-30s\033[0m %s\n", $$1, $$2}'

.DEFAULT_GOAL := help
