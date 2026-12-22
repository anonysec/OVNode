// Copyright (c) 2026 anonysec
// SPDX-License-Identifier: MIT

package httpapi

import (
	"testing"

	"ovnode/internal/fsx"
	"ovnode/internal/testenv"
)

func TestMain(m *testing.M) {
	// Never exec the host firewall from tests (a live-host test run would
	// otherwise flush/rewrite the production NAT rules).
	natApply = func() error { return nil }
	testenv.Run(m, fsx.EnvFileSource)
}
