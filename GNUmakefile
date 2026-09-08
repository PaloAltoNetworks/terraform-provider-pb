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

# Interactive scaffolding: pick from what generator_config.yml declares and the
# filesystem says is not yet implemented. Nothing to type but the label.
new:
	go run ./cmd/pbgen new

# What is left to scaffold. Same survey as `make new`, without the prompts.
list-todo:
	go run ./cmd/pbgen list

# Scaffold a resource package non-interactively. Run generate-schemas first: pbgen refuses to
# scaffold a resource whose generated schema does not exist.
#   make new-resource NAME=sign_in_rule ENDPOINT=/v1/policy/sign-in/rules LABEL="Sign-In Rule"
new-resource:
	@test -n "$(NAME)" || (echo "usage: make new-resource NAME=<snake_name> ENDPOINT=<endpoint> [LABEL=<label>]"; exit 1)
	@test -n "$(ENDPOINT)" || (echo "usage: make new-resource NAME=<snake_name> ENDPOINT=<endpoint> [LABEL=<label>]"; exit 1)
	go run ./cmd/pbgen resource $(NAME) --path "$(ENDPOINT)" $(if $(LABEL),--label "$(LABEL)")

# Scaffold a plural data source package.
#   make new-list-datasource NAME=sign_in_rules ENDPOINT=/v1/policy/sign-in
new-list-datasource:
	@test -n "$(NAME)" || (echo "usage: make new-list-datasource NAME=<snake_name> ENDPOINT=<endpoint> [LABEL=<label>]"; exit 1)
	@test -n "$(ENDPOINT)" || (echo "usage: make new-list-datasource NAME=<snake_name> ENDPOINT=<endpoint> [LABEL=<label>]"; exit 1)
	go run ./cmd/pbgen list-datasource $(NAME) --base "$(ENDPOINT)" $(if $(LABEL),--label "$(LABEL)")

fmt:
	gofmt -s -w -e .

test:
	go test -v -cover -timeout=120s -parallel=10 ./...

testacc:
	TF_ACC=1 go test -v -cover -timeout 120m ./...

.PHONY: fmt lint test testacc build install generate generate-schemas new list-todo new-resource new-list-datasource
