# Copyright (c) Palo Alto Networks, Inc.
# SPDX-License-Identifier: MPL-2.0

# Temporary static Terraform registry and docs site for early pb provider builds,
# served from a private S3 bucket through CloudFront. Remove with `terraform destroy`
# once the provider is on registry.terraform.io.

terraform {
  required_version = ">= 1.5"

  # The state bucket was created by hand (versioned), since this configuration cannot create its own backend.
  backend "s3" {
    bucket       = "pb-terraform-registry-tfstate-dev-us"
    key          = "registry/terraform.tfstate"
    region       = "us-east-1"
    profile      = "aws-talon-dev-us"
    encrypt      = true
    use_lockfile = true
  }

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 6.0"
    }
  }
}

provider "aws" {
  profile = "aws-talon-dev-us"
  region  = "us-east-1"

  default_tags {
    tags = {
      Name    = "pb-terraform-registry"
      Purpose = "temporary pb terraform provider registry"
    }
  }
}

locals {
  hostname        = "terraform.dev-us.talon-sec.com"
  certificate_arn = "arn:aws:acm:us-east-1:423623833789:certificate/6acc37b9-40ac-4187-a636-6087cd228d5f"
}

data "aws_route53_zone" "dev_us" {
  name         = "dev-us.talon-sec.com"
  private_zone = false
}

data "aws_cloudfront_cache_policy" "caching_optimized" {
  name = "Managed-CachingOptimized"
}

resource "aws_s3_bucket" "registry" {
  bucket        = "pb-terraform-registry-dev-us"
  force_destroy = true
}

resource "aws_cloudfront_origin_access_control" "registry" {
  name                              = "pb-terraform-registry"
  origin_access_control_origin_type = "s3"
  signing_behavior                  = "always"
  signing_protocol                  = "sigv4"
}

# S3 behind CloudFront has no directory indexes, so MkDocs' /docs/resources/x/ URLs need index.html appended.
resource "aws_cloudfront_function" "directory_index" {
  name    = "pb-terraform-registry-directory-index"
  runtime = "cloudfront-js-2.0"
  publish = true
  code    = <<-EOT
    function handler(event) {
      var request = event.request;
      if (request.uri === "/docs") {
        return { statusCode: 301, statusDescription: "Moved Permanently", headers: { location: { value: "/docs/" } } };
      }
      if (request.uri.endsWith("/")) {
        request.uri += "index.html";
      }
      return request;
    }
  EOT
}

resource "aws_cloudfront_distribution" "registry" {
  enabled             = true
  aliases             = [local.hostname]
  default_root_object = "index.html"
  http_version        = "http2and3"
  is_ipv6_enabled     = true
  price_class         = "PriceClass_100"

  origin {
    origin_id                = "s3"
    domain_name              = aws_s3_bucket.registry.bucket_regional_domain_name
    origin_access_control_id = aws_cloudfront_origin_access_control.registry.id
  }

  default_cache_behavior {
    target_origin_id       = "s3"
    viewer_protocol_policy = "redirect-to-https"
    allowed_methods        = ["GET", "HEAD"]
    cached_methods         = ["GET", "HEAD"]
    cache_policy_id        = data.aws_cloudfront_cache_policy.caching_optimized.id
    compress               = true

    function_association {
      event_type   = "viewer-request"
      function_arn = aws_cloudfront_function.directory_index.arn
    }
  }

  restrictions {
    geo_restriction {
      restriction_type = "none"
    }
  }

  viewer_certificate {
    acm_certificate_arn      = local.certificate_arn
    ssl_support_method       = "sni-only"
    minimum_protocol_version = "TLSv1.2_2021"
  }
}

resource "aws_s3_bucket_policy" "registry" {
  bucket = aws_s3_bucket.registry.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid       = "CloudFrontRead"
      Effect    = "Allow"
      Principal = { Service = "cloudfront.amazonaws.com" }
      Action    = "s3:GetObject"
      Resource  = "${aws_s3_bucket.registry.arn}/*"
      Condition = {
        StringEquals = { "AWS:SourceArn" = aws_cloudfront_distribution.registry.arn }
      }
    }]
  })
}

resource "aws_route53_record" "registry_ipv4" {
  zone_id = data.aws_route53_zone.dev_us.zone_id
  name    = local.hostname
  type    = "A"

  alias {
    name                   = aws_cloudfront_distribution.registry.domain_name
    zone_id                = aws_cloudfront_distribution.registry.hosted_zone_id
    evaluate_target_health = false
  }
}

resource "aws_route53_record" "registry_ipv6" {
  zone_id = data.aws_route53_zone.dev_us.zone_id
  name    = local.hostname
  type    = "AAAA"

  alias {
    name                   = aws_cloudfront_distribution.registry.domain_name
    zone_id                = aws_cloudfront_distribution.registry.hosted_zone_id
    evaluate_target_health = false
  }
}

# GPG key that signs each release's SHA256SUMS. Secrets are write-only so they never reach the state file;
# bump signing_key_version to push new file contents.
locals {
  signing_key_dir     = pathexpand("~/Desktop/pb-provider-signing-key")
  signing_key_version = 1
}

resource "aws_ssm_parameter" "signing_key_private" {
  name             = "/pb-terraform-registry/signing-key/private"
  type             = "SecureString"
  tier             = "Advanced"
  value_wo         = file("${local.signing_key_dir}/pb-provider-private.asc")
  value_wo_version = local.signing_key_version
}

resource "aws_ssm_parameter" "signing_key_passphrase" {
  name             = "/pb-terraform-registry/signing-key/passphrase"
  type             = "SecureString"
  value_wo         = trimspace(file("${local.signing_key_dir}/PASSPHRASE.txt"))
  value_wo_version = local.signing_key_version
}

resource "aws_ssm_parameter" "signing_key_public" {
  name  = "/pb-terraform-registry/signing-key/public"
  type  = "String"
  value = file("${local.signing_key_dir}/pb-provider-public.asc")
}

resource "aws_ssm_parameter" "signing_key_fingerprint" {
  name  = "/pb-terraform-registry/signing-key/fingerprint"
  type  = "String"
  value = replace(trimspace(file("${local.signing_key_dir}/FINGERPRINT.txt")), " ", "")
}

output "bucket" {
  value = aws_s3_bucket.registry.bucket
}

output "distribution_id" {
  value = aws_cloudfront_distribution.registry.id
}

output "url" {
  value = "https://${local.hostname}"
}
