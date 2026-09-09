default: fmt lint install generate

build:
	go build -v ./...

install: build
	go install -v ./...

lint:
	golangci-lint run

generate:
	cd tools; go generate ./...

generate-schemas:
	./scripts/codegen/generate.sh

# Scaffold a resource or data source package: pick from what generator_config.yml
# declares and the filesystem says is not yet implemented. Run generate-schemas
# first — pbgen refuses to scaffold something with no generated schema.
#
# `go run ./cmd/pbgen list` prints the same survey without prompting, and
# `go run ./cmd/pbgen resource|list-datasource` is the non-interactive form.
new:
	go run ./cmd/pbgen new

.PHONY: fmt lint test testacc build install generate generate-schemas new
