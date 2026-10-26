// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package optionb

import "example.com/terraform-provider-orderpoc/internal/writeretry"

// Option B spreads one policy over many resources, and Terraform applies them
// in parallel, so every write retries the API's concurrent-write rejection.
func retry(fn func() error) error { return writeretry.Do(fn) }
