// Package tests_test checks rules that span the packages of the module.
package tests_test

import (
	"os/exec"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const modulePath = "github.com/effective-security/porto/"

// credentialsImporters are the packages that may import gserver/credentials,
// which has the token types of the clients and imports nothing from porto.
var credentialsImporters = []string{
	"pkg/retriable",
	"pkg/rpcclient",
}

// TestPkgDoesNotImportServers checks that the infrastructure and HTTP helper
// packages do not depend on the servers built from them: an application that
// uses only a cache must not link a gRPC server, and gserver must stay free
// to use any of them.
func TestPkgDoesNotImportServers(t *testing.T) {
	t.Parallel()

	const format = `{{.ImportPath}} {{join .Imports " "}}`
	out, err := exec.CommandContext(t.Context(), "go", "list", "-f", format,
		modulePath+"pkg/...", modulePath+"xhttp/...").Output()
	require.NoError(t, err)

	lines := strings.Split(strings.TrimSpace(string(out)), "\n")
	require.Greater(t, len(lines), 10, "go list must find the packages")
	for _, line := range lines {
		fields := strings.Fields(line)
		pkg := strings.TrimPrefix(fields[0], modulePath)
		for _, imported := range fields[1:] {
			dep, ok := strings.CutPrefix(imported, modulePath)
			if !ok {
				continue
			}
			if dep == "gserver/credentials" && slices.Contains(credentialsImporters, pkg) {
				continue
			}
			root, _, _ := strings.Cut(dep, "/")
			assert.NotContains(t, []string{"gserver", "restserver"}, root, "%s imports %s", pkg, dep)
		}
	}
}
