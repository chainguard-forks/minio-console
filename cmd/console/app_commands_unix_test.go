// This file is part of MinIO Console Server
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU Affero General Public License for more details.
//
// You should have received a copy of the GNU Affero General Public License
// along with this program.  If not, see <http://www.gnu.org/licenses/>.

//go:build unix

package main

import (
	"path/filepath"
	"syscall"
	"testing"

	"github.com/minio/console/pkg/certs"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A CAs path that is a named pipe stops the start instead of making it
// wait for a writer.
func TestStartServerStopsOnCAsPathThatIsAPipe(t *testing.T) {
	keepCertGlobals(t)
	dir := t.TempDir()
	require.NoError(t, syscall.Mkfifo(filepath.Join(dir, certs.CertsCADir), 0o600))

	err := StartServer(serverContext(t, map[string]string{"certs-dir": dir}))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "is neither a file nor a directory")
}
