BIN := $(CURDIR)/bin

default: build test

# The provider binary that .terraformrc points dev_overrides at, plus the pocctl CLI.
build:
	go build -o $(BIN)/terraform-provider-orderpoc .
	go build -o $(BIN)/pocctl ./cmd/pocctl

test:
	go test -count=1 ./...

vet:
	go vet ./...

fmt:
	gofmt -s -w .

# dev_overrides needs an absolute path, so the CLI config is generated rather than committed.
tfrc:
	@printf 'provider_installation {\n  dev_overrides {\n    "example.com/poc/orderpoc" = "%s"\n  }\n  direct {}\n}\n' "$(BIN)" > .terraformrc
	@echo "wrote .terraformrc; use: export TF_CLI_CONFIG_FILE=$(CURDIR)/.terraformrc"

# Plans the smoke example against a throwaway data file, proving the binary serves and configures.
smoke: build tfrc
	cd examples/smoke && TF_CLI_CONFIG_FILE=$(CURDIR)/.terraformrc terraform plan -input=false

.PHONY: default build test vet fmt tfrc smoke
