default: fmt lint install generate

# Two steps, because they do different jobs. The first compiles every package,
# including ones no binary reaches (cmd/pbgen, tools), and discards the output —
# it is the whole-module type check. The second writes the binary that
# dev/terraform/.terraformrc points dev_overrides at; without it `make build`
# succeeds while dev/terraform keeps running whatever was there before.
build:
	go build -v ./...
	go build -o bin/terraform-provider-prisma-browser ./

install: build
	go install -v ./...

lint:
	golangci-lint run

fmt:
	gofmt -s -w -e .

generate:
	cd tools; go generate ./...

# Regenerate internal/generated from the committed apispec.yml. Nothing is
# fetched: to move to a newer spec, replace apispec.yml and run this. Review the
# diff of provider_code_spec.json alongside internal/generated.
generate-schemas:
	./scripts/generate.sh

# Unit tests: no credentials, no tenant. This is what runs on every pull request.
# Every TestAcc* skips without TF_ACC.
#
# One package: go test ./internal/provider/resources/signinrule/
# One test:    go test ./internal/provider/resources/signinrule/ -run TestBodyFromPlan -v
test:
	go test -cover -timeout=120s -parallel=10 ./...

# Acceptance tests: these create real objects in the configured tenant.
#
# Needs PB_CLIENT_ID, PB_CLIENT_SECRET and PB_TSG_ID; every TestAcc* skips
# without them, and the job still exits 0, so a green run proves nothing unless
# they are set. -count=1 because a cached `ok` would report success without
# contacting the API at all.
#
# One resource: TF_ACC=1 go test ./internal/provider/resources/signinrule/ -run TestAcc -v -count=1
testacc:
	TF_ACC=1 go test -v -cover -timeout 120m -count=1 ./...

# Delete what a failed acceptance run left in the tenant. Only objects whose
# name carries the acctest.NamePrefix are touched, so this cannot remove
# anything the suite did not create. Needs the same credentials as testacc.
# Only the packages that register sweepers, and -p 1 so they do not run
# concurrently: a sweep deleting rules while another package's acceptance tests
# are using them fails those tests.
sweep:
	TF_ACC=1 go test -v -timeout 30m -p 1 \
		./internal/provider/resources/accessanddatarule \
		./internal/provider/resources/signinrule \
		./internal/provider/resources/securityrule \
		./internal/provider/resources/customizationrule \
		./internal/provider/resources/usergroup \
		./internal/provider/resources/devicegroup \
		./internal/provider/resources/customapplication \
		-sweep=all

# Scaffold a resource or data source package: pick from what generator_config.yml
# declares and the filesystem says is not yet implemented. Run generate-schemas
# first — pbgen refuses to scaffold something with no generated schema.
#
# `go run ./cmd/pbgen list` prints the same survey without prompting, and
# `go run ./cmd/pbgen resource|list-datasource` is the non-interactive form.
new:
	go run ./cmd/pbgen new

.PHONY: fmt lint test testacc sweep build install generate generate-schemas new
