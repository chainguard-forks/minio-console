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
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"flag"
	"math/big"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"testing"
	"time"

	"github.com/minio/cli"
	"github.com/minio/console/api"
	"github.com/minio/console/pkg/certs"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// serverContext returns a cli context with the given flags of the server
// command set, and no other.
func serverContext(t *testing.T, flags map[string]string) *cli.Context {
	t.Helper()
	fs := flag.NewFlagSet("server", flag.ContinueOnError)
	var args []string
	for _, name := range []string{"certs-dir", "tls-certificate", "tls-key", "tls-ca"} {
		fs.String(name, "", "")
		if v, ok := flags[name]; ok {
			args = append(args, "-"+name, v)
		}
	}
	require.NoError(t, fs.Parse(args))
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

// writePair writes a self-signed certificate, which may sign others, and its
// key, PEM-encoded, to certFile and keyFile. It returns the certificate.
func writePair(t *testing.T, certFile, keyFile string) *x509.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "localhost"},
		DNSNames:              []string{"localhost"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	require.NoError(t, err)
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	require.NoError(t, err)
	require.NoError(t, os.MkdirAll(filepath.Dir(certFile), 0o700))
	require.NoError(t, os.WriteFile(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600))
	require.NoError(t, os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0o600))
	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	return cert
}

// skipAsRoot skips a test that needs a permission to be denied: root is
// denied none.
func skipAsRoot(t *testing.T) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("os.Chmod does not deny a permission on Windows")
	}
	if os.Geteuid() == 0 {
		t.Skip("root is denied no permission")
	}
}

func writeFile(t *testing.T, name, content string) {
	t.Helper()
	require.NoError(t, os.MkdirAll(filepath.Dir(name), 0o700))
	require.NoError(t, os.WriteFile(name, []byte(content), 0o600))
}

// A certificate pair or a CAs path that is there and fails to load stops
// the start, with its error.
func TestStartServerStopsOnCertsThatFailToLoad(t *testing.T) {
	tests := []struct {
		name string
		// setup writes into the certs directory dir and returns the other
		// flags.
		setup   func(t *testing.T, dir string) map[string]string
		wantErr func(dir string) string
	}{
		{
			name: "public.crt and private.key with no PEM data",
			setup: func(t *testing.T, dir string) map[string]string {
				writeFile(t, filepath.Join(dir, certs.PublicCertFile), "not a certificate\n")
				writeFile(t, filepath.Join(dir, certs.PrivateKeyFile), "not a key\n")
				return nil
			},
			wantErr: func(dir string) string { return "unable to load certificates at " + dir },
		},
		{
			name: "a valid public.crt and an empty private.key",
			setup: func(t *testing.T, dir string) map[string]string {
				writePair(t, filepath.Join(dir, certs.PublicCertFile), filepath.Join(dir, certs.PrivateKeyFile))
				writeFile(t, filepath.Join(dir, certs.PrivateKeyFile), "")
				return nil
			},
			wantErr: func(string) string { return "the private key contains no PEM data" },
		},
		{
			name: "a valid pair, and a domain directory whose pair has no PEM data",
			setup: func(t *testing.T, dir string) map[string]string {
				writePair(t, filepath.Join(dir, certs.PublicCertFile), filepath.Join(dir, certs.PrivateKeyFile))
				writeFile(t, filepath.Join(dir, "example.com", certs.PublicCertFile), "not a certificate\n")
				writeFile(t, filepath.Join(dir, "example.com", certs.PrivateKeyFile), "not a key\n")
				return nil
			},
			wantErr: func(dir string) string { return "unable to load certificates at " + dir },
		},
		{
			name: "a CAs path that is a file with no certificate in it",
			setup: func(t *testing.T, dir string) map[string]string {
				writeFile(t, filepath.Join(dir, certs.CertsCADir), "not a certificate\n")
				return nil
			},
			wantErr: func(dir string) string { return "unable to load certificates at " + dir },
		},
		{
			name: "--tls-certificate and --tls-key with no PEM data, no pair in the certs directory",
			setup: func(t *testing.T, _ string) map[string]string {
				other := t.TempDir()
				writeFile(t, filepath.Join(other, "tls.crt"), "not a certificate\n")
				writeFile(t, filepath.Join(other, "tls.key"), "not a key\n")
				return map[string]string{"tls-certificate": filepath.Join(other, "tls.crt"), "tls-key": filepath.Join(other, "tls.key")}
			},
			wantErr: func(string) string { return "unable to load TLS certificate '" },
		},
		{
			name: "a valid pair, and --tls-certificate and --tls-key with no PEM data",
			setup: func(t *testing.T, dir string) map[string]string {
				writePair(t, filepath.Join(dir, certs.PublicCertFile), filepath.Join(dir, certs.PrivateKeyFile))
				other := t.TempDir()
				writeFile(t, filepath.Join(other, "tls.crt"), "not a certificate\n")
				writeFile(t, filepath.Join(other, "tls.key"), "not a key\n")
				return map[string]string{"tls-certificate": filepath.Join(other, "tls.crt"), "tls-key": filepath.Join(other, "tls.key")}
			},
			wantErr: func(string) string { return "the private key contains no PEM data" },
		},
		{
			name: "--tls-certificate that is not there, no pair in the certs directory",
			setup: func(t *testing.T, _ string) map[string]string {
				other := t.TempDir()
				return map[string]string{"tls-certificate": filepath.Join(other, "tls.crt"), "tls-key": filepath.Join(other, "tls.key")}
			},
			wantErr: func(string) string { return "unable to load TLS certificate '" },
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			keepCertGlobals(t)
			dir := t.TempDir()
			flags := tt.setup(t, dir)
			if flags == nil {
				flags = map[string]string{}
			}
			flags["certs-dir"] = dir

			err := StartServer(serverContext(t, flags))
			require.Error(t, err)
			assert.Contains(t, err.Error(), tt.wantErr(dir))
		})
	}
}

// --tls-certificate and --tls-key that load add their certificate to the
// console's public certificates, with or without a pair of its own.
func TestLoadAllCertsWithAFlagPair(t *testing.T) {
	for _, ownPair := range []bool{false, true} {
		t.Run("a pair in the certs directory: "+strconv.FormatBool(ownPair), func(t *testing.T) {
			keepCertGlobals(t)
			dir := t.TempDir()
			want := 1
			if ownPair {
				writePair(t, filepath.Join(dir, certs.PublicCertFile), filepath.Join(dir, certs.PrivateKeyFile))
				want = 2
			}
			other := t.TempDir()
			writePair(t, filepath.Join(other, "tls.crt"), filepath.Join(other, "tls.key"))

			require.NoError(t, loadAllCerts(serverContext(t, map[string]string{
				"certs-dir":       dir,
				"tls-certificate": filepath.Join(other, "tls.crt"),
				"tls-key":         filepath.Join(other, "tls.key"),
			})))
			assert.Len(t, api.GlobalPublicCerts, want)
		})
	}
}

// A certs directory that cannot be created leaves nothing to load: the
// console still starts without TLS certificates, as before.
func TestLoadAllCertsWithoutCertsDir(t *testing.T) {
	keepCertGlobals(t)
	file := filepath.Join(t.TempDir(), "file")
	writeFile(t, file, "")
	var logged []string
	api.LogError = func(msg string, _ ...interface{}) { logged = append(logged, msg) }

	// The certs directory would be under a regular file, so it cannot be
	// created.
	err := loadAllCerts(serverContext(t, map[string]string{"certs-dir": filepath.Join(file, "certs")}))
	assert.NoError(t, err)
	assert.Len(t, logged, 1)
	assert.Empty(t, api.GlobalPublicCerts)
}

// A CAs directory that cannot be created does not keep the console's own
// certificate from loading. A CAs path that is a file of certificates is
// loaded as such.
func TestLoadAllCertsWhenCAsCannotBeCreated(t *testing.T) {
	keepCertGlobals(t)
	dir := t.TempDir()
	writePair(t, filepath.Join(dir, certs.PublicCertFile), filepath.Join(dir, certs.PrivateKeyFile))
	ca := writePair(t, filepath.Join(t.TempDir(), "ca.crt"), filepath.Join(t.TempDir(), "ca.key"))
	writeFile(t, filepath.Join(dir, certs.CertsCADir), string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.Raw})))
	var logged []string
	api.LogError = func(msg string, _ ...interface{}) { logged = append(logged, msg) }

	err := loadAllCerts(serverContext(t, map[string]string{"certs-dir": dir}))
	require.NoError(t, err)
	assert.Len(t, logged, 1)
	assert.Len(t, api.GlobalPublicCerts, 1)
	require.NotNil(t, api.GlobalRootCAs)
	_, err = ca.Verify(x509.VerifyOptions{Roots: api.GlobalRootCAs})
	assert.NoError(t, err)
}

// A certs directory that cannot be created, or searched, for lack of
// permission is logged, and the rest is loaded all the same.
func TestLoadAllCertsWhenCertsDirIsDenied(t *testing.T) {
	skipAsRoot(t)
	tests := []struct {
		name string
		// setup returns the certs directory, under base.
		setup func(t *testing.T, base string) string
	}{
		{
			name: "not there, under a directory that may be searched and not written",
			setup: func(t *testing.T, base string) string {
				denyUntilCleanup(t, base, 0o500)
				return filepath.Join(base, "certs")
			},
		},
		{
			name: "not there, under a directory that may not be searched",
			setup: func(t *testing.T, base string) string {
				denyUntilCleanup(t, base, 0)
				return filepath.Join(base, "certs")
			},
		},
		{
			name: "there, and it may not be searched",
			setup: func(t *testing.T, base string) string {
				dir := filepath.Join(base, "certs")
				writePair(t, filepath.Join(dir, certs.PublicCertFile), filepath.Join(dir, certs.PrivateKeyFile))
				denyUntilCleanup(t, dir, 0)
				return dir
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			keepCertGlobals(t)
			other := t.TempDir()
			writePair(t, filepath.Join(other, "tls.crt"), filepath.Join(other, "tls.key"))
			dir := tt.setup(t, t.TempDir())
			var logged []string
			api.LogError = func(msg string, _ ...interface{}) { logged = append(logged, msg) }

			err := loadAllCerts(serverContext(t, map[string]string{
				"certs-dir":       dir,
				"tls-certificate": filepath.Join(other, "tls.crt"),
				"tls-key":         filepath.Join(other, "tls.key"),
			}))
			require.NoError(t, err)
			require.Len(t, logged, 1)
			assert.Contains(t, logged[0], "Unable to use certs directory")
			assert.Len(t, api.GlobalPublicCerts, 1)
		})
	}
}

// denyUntilCleanup sets the mode of dir to mode, and back to 0o700 when the
// test ends, so that its files can be removed.
func denyUntilCleanup(t *testing.T, dir string, mode os.FileMode) {
	t.Helper()
	require.NoError(t, os.Chmod(dir, mode))
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
}
