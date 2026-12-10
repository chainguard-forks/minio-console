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

package main

import (
	"flag"
	"os"
	"path/filepath"
	"testing"

	"github.com/minio/cli"
	"github.com/minio/console/api"
	"github.com/minio/console/pkg/certs"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// certsDirContext returns a cli context with --certs-dir set to dir and no
// other flag.
func certsDirContext(t *testing.T, dir string) *cli.Context {
	t.Helper()
	fs := flag.NewFlagSet("server", flag.ContinueOnError)
	fs.String("certs-dir", "", "")
	require.NoError(t, fs.Parse([]string{"-certs-dir", dir}))
	return cli.NewContext(nil, fs, &cli.Context{})
}

// keepCertGlobals restores the globals that loadAllCerts sets.
func keepCertGlobals(t *testing.T) {
	t.Helper()
	certsDir, certsCADir := certs.GlobalCertsDir, certs.GlobalCertsCADir
	rootCAs, publicCerts, manager := api.GlobalRootCAs, api.GlobalPublicCerts, api.GlobalTLSCertsManager
	logError := api.LogError
	t.Cleanup(func() {
		certs.GlobalCertsDir, certs.GlobalCertsCADir = certsDir, certsCADir
		api.GlobalRootCAs, api.GlobalPublicCerts, api.GlobalTLSCertsManager = rootCAs, publicCerts, manager
		api.LogError = logError
	})
}

// A public.crt and private.key that are there but fail to load stop the
// start, with the error of the certificates.
func TestStartServerStopsOnCertsThatFailToLoad(t *testing.T) {
	keepCertGlobals(t)
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, certs.PublicCertFile), []byte("not a certificate\n"), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(dir, certs.PrivateKeyFile), []byte("not a key\n"), 0o600))

	err := StartServer(certsDirContext(t, dir))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "unable to load certificates at "+dir)
}

// A certs directory that cannot be created leaves nothing to load: the
// console still starts without TLS certificates, as before.
func TestLoadAllCertsWithoutCertsDir(t *testing.T) {
	keepCertGlobals(t)
	file := filepath.Join(t.TempDir(), "file")
	require.NoError(t, os.WriteFile(file, nil, 0o600))
	var logged []string
	api.LogError = func(msg string, _ ...interface{}) { logged = append(logged, msg) }

	// The CAs directory would be under a regular file, so it cannot be
	// created.
	err := loadAllCerts(certsDirContext(t, filepath.Join(file, "certs")))
	assert.NoError(t, err)
	assert.Len(t, logged, 1)
	assert.Empty(t, api.GlobalPublicCerts)
}
