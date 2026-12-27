export GOFLAGS := -mod=mod
BINARY := opencode-warp
INSTALL_BIN := $(HOME)/.local/bin/$(BINARY)
LDFLAGS := -s -w

.PHONY: build install test vet check cross clean

build:
	go build -ldflags="$(LDFLAGS)" -o $(BINARY) ./cmd/opencode-warp

install:
	mkdir -p $(dir $(INSTALL_BIN))
	go build -ldflags="$(LDFLAGS)" -o $(INSTALL_BIN) ./cmd/opencode-warp

test:
	go test -count=1 -race ./cmd/... ./internal/...

vet:
	go vet ./cmd/... ./internal/...

check: vet test
	cd third_party/usque && go test -count=1 -race ./api ./internal
	bun test plugin/

cross:
	GOOS=windows GOARCH=amd64 go build -ldflags="$(LDFLAGS)" -o $(BINARY).exe ./cmd/opencode-warp
	GOOS=linux   GOARCH=amd64 go build -ldflags="$(LDFLAGS)" -o $(BINARY)-linux-amd64 ./cmd/opencode-warp

clean:
	rm -f $(BINARY) $(BINARY).exe $(BINARY)-linux-amd64
