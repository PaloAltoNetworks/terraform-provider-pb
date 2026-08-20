.PHONY: init plan apply destroy fmt validate build clean help

# Point Terraform to local provider binary
export TF_CLI_CONFIG_FILE := $(shell pwd)/.terraformrc
export REPO_ROOT := $(shell cd ../.. && pwd)

# Build the provider locally (must run before init)
build:
	@echo "Building provider to $(REPO_ROOT)/bin/terraform-provider-pb..."
	@cd $(REPO_ROOT) && go build -o bin/terraform-provider-pb ./

init: build
	@echo "Initializing Terraform with local provider override..."
	terraform init -upgrade

plan:
	terraform plan

apply:
	terraform apply

destroy:
	terraform destroy

fmt:
	terraform fmt

validate:
	terraform validate

clean: destroy
	rm -rf .terraform .terraform.lock.hcl terraform.tfstate* .terraform.tfvars

help:
	@echo "Local Terraform testing targets (uses local provider override):"
	@echo "  make build    - Build provider binary to ../../bin/"
	@echo "  make init     - Build + initialize Terraform (auto-runs build)"
	@echo "  make plan     - Preview changes"
	@echo "  make apply    - Apply changes"
	@echo "  make destroy  - Destroy resources"
	@echo "  make fmt      - Format .tf files"
	@echo "  make validate - Validate configuration"
	@echo "  make clean    - Destroy + remove .terraform"
	@echo ""
	@echo "Config file: .terraformrc (points to ../../bin/terraform-provider-pb)"
