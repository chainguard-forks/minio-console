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
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"flag"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"runtime"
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
			wantErr: func(dir string) string { return "unable to load TLS certificate '" + filepath.Join(dir, "example.com") },
		},
		{
			name: "a CAs path that is a file with no certificate in it",
			setup: func(t *testing.T, dir string) map[string]string {
				writeFile(t, filepath.Join(dir, certs.CertsCADir), "not a certificate\n")
				return nil
			},
			wantErr: func(string) string { return "does not contain a valid X.509 PEM-encoded certificate" },
		},
		{
			name: "--tls-certificate and --tls-key with no PEM data, no pair in the certs directory",
			setup: func(t *testing.T, dir string) map[string]string {
				other := t.TempDir()
				writeFile(t, filepath.Join(other, "tls.crt"), "not a certificate\n")
				writeFile(t, filepath.Join(other, "tls.key"), "not a key\n")
				return map[string]string{"tls-certificate": filepath.Join(other, "tls.crt"), "tls-key": filepath.Join(other, "tls.key")}
			},
			wantErr: func(string) string { return "unable to load TLS certificate '" },
		},
		{
			name: "a valid --tls-certificate and an empty --tls-key, no pair in the certs directory",
			setup: func(t *testing.T, dir string) map[string]string {
				other := t.TempDir()
				writePair(t, filepath.Join(other, "tls.crt"), filepath.Join(other, "tls.key"))
				writeFile(t, filepath.Join(other, "tls.key"), "")
				return map[string]string{"tls-certificate": filepath.Join(other, "tls.crt"), "tls-key": filepath.Join(other, "tls.key")}
			},
			wantErr: func(string) string { return "unable to load TLS certificate '" },
		},
		{
			name: "a CAs directory that cannot be read",
			setup: func(t *testing.T, dir string) map[string]string {
				skipAsRoot(t)
				require.NoError(t, os.Mkdir(filepath.Join(dir, certs.CertsCADir), 0o700))
				require.NoError(t, os.Chmod(filepath.Join(dir, certs.CertsCADir), 0))
				t.Cleanup(func() { _ = os.Chmod(filepath.Join(dir, certs.CertsCADir), 0o700) })
				return nil
			},
			wantErr: func(dir string) string { return "unable to load the CAs at " + filepath.Join(dir, certs.CertsCADir) },
		},
		{
			name: "a file in the CAs directory that cannot be read",
			setup: func(t *testing.T, dir string) map[string]string {
				skipAsRoot(t)
				writeFile(t, filepath.Join(dir, certs.CertsCADir, "ca.crt"), "")
				require.NoError(t, os.Chmod(filepath.Join(dir, certs.CertsCADir, "ca.crt"), 0))
				return nil
			},
			wantErr: func(dir string) string { return "unable to load the CAs at " + filepath.Join(dir, certs.CertsCADir) },
		},
		{
			name: "a CAs path that is a symbolic link to nothing",
			setup: func(t *testing.T, dir string) map[string]string {
				require.NoError(t, os.Symlink(filepath.Join(dir, "missing"), filepath.Join(dir, certs.CertsCADir)))
				return nil
			},
			wantErr: func(string) string { return "is a symbolic link to a path that is not there" },
		},
		{
			name: "a CAs path that is a symbolic link into a directory that may not be searched",
			setup: func(t *testing.T, dir string) map[string]string {
				skipAsRoot(t)
				denied := t.TempDir()
				require.NoError(t, os.Mkdir(filepath.Join(denied, "cas"), 0o700))
				denyUntilCleanup(t, denied, 0)
				writePair(t, filepath.Join(dir, certs.PublicCertFile), filepath.Join(dir, certs.PrivateKeyFile))
				require.NoError(t, os.Symlink(filepath.Join(denied, "cas"), filepath.Join(dir, certs.CertsCADir)))
				return nil
			},
			wantErr: func(dir string) string { return "unable to load the CAs at " + filepath.Join(dir, certs.CertsCADir) },
		},
		{
			name: "public.crt that is a symbolic link into a directory that may not be searched",
			setup: func(t *testing.T, dir string) map[string]string {
				skipAsRoot(t)
				denied := t.TempDir()
				writePair(t, filepath.Join(denied, "tls.crt"), filepath.Join(dir, certs.PrivateKeyFile))
				denyUntilCleanup(t, denied, 0)
				require.NoError(t, os.Symlink(filepath.Join(denied, "tls.crt"), filepath.Join(dir, certs.PublicCertFile)))
				return nil
			},
			wantErr: func(dir string) string { return filepath.Join(dir, certs.PublicCertFile) + " cannot be reached" },
		},
		{
			name: "private.key that is a symbolic link to nothing",
			setup: func(t *testing.T, dir string) map[string]string {
				writePair(t, filepath.Join(dir, certs.PublicCertFile), filepath.Join(dir, "gone.key"))
				require.NoError(t, os.Remove(filepath.Join(dir, "gone.key")))
				require.NoError(t, os.Symlink(filepath.Join(dir, "gone.key"), filepath.Join(dir, certs.PrivateKeyFile)))
				return nil
			},
			wantErr: func(dir string) string { return filepath.Join(dir, certs.PrivateKeyFile) + " cannot be reached" },
		},
		{
			name: "a valid pair, and a domain directory whose public.crt is a symbolic link to nothing",
			setup: func(t *testing.T, dir string) map[string]string {
				writePair(t, filepath.Join(dir, certs.PublicCertFile), filepath.Join(dir, certs.PrivateKeyFile))
				require.NoError(t, os.Mkdir(filepath.Join(dir, "example.com"), 0o700))
				writePair(t, filepath.Join(dir, "gone.crt"), filepath.Join(dir, "example.com", certs.PrivateKeyFile))
				require.NoError(t, os.Remove(filepath.Join(dir, "gone.crt")))
				require.NoError(t, os.Symlink(filepath.Join(dir, "gone.crt"), filepath.Join(dir, "example.com", certs.PublicCertFile)))
				return nil
			},
			wantErr: func(dir string) string {
				return filepath.Join(dir, "example.com", certs.PublicCertFile) + " cannot be reached"
			},
		},
		{
			name: "public.crt that is a directory, and a valid private.key",
			setup: func(t *testing.T, dir string) map[string]string {
				writePair(t, filepath.Join(dir, "unused.crt"), filepath.Join(dir, certs.PrivateKeyFile))
				require.NoError(t, os.Mkdir(filepath.Join(dir, certs.PublicCertFile), 0o700))
				return nil
			},
			wantErr: func(dir string) string { return filepath.Join(dir, certs.PublicCertFile) + " is not a file" },
		},
		{
			name: "a valid pair, and --tls-certificate and --tls-key with an encrypted key that only the manager can load",
			setup: func(t *testing.T, dir string) map[string]string {
				writePair(t, filepath.Join(dir, certs.PublicCertFile), filepath.Join(dir, certs.PrivateKeyFile))
				other := t.TempDir()
				writePair(t, filepath.Join(other, "tls.crt"), filepath.Join(other, "tls.key"))
				encryptKey(t, filepath.Join(other, "tls.key"), "secret")
				t.Setenv(certs.EnvCertPassword, "secret")
				_, err := certs.LoadX509KeyPair(filepath.Join(other, "tls.crt"), filepath.Join(other, "tls.key"))
				require.NoError(t, err)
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

// --tls-certificate and --tls-key that the HTTPS listener can load do not
// stop the start: with data after the key's PEM block, or text after the
// certificate's. As before, a certificate file with text after its PEM block
// is not counted among the console's public certificates.
func TestLoadAllCertsAcceptsWhatIsServed(t *testing.T) {
	tests := []struct {
		name      string
		ownPair   bool
		certAfter string
		keyAfter  string
		want      int
	}{
		{name: "a blank line after the key, no pair in the certs directory", keyAfter: "\n", want: 1},
		{name: "text after the certificate, no pair in the certs directory", certAfter: "a comment\n", want: 0},
		{name: "text after the certificate, a pair in the certs directory", ownPair: true, certAfter: "a comment\n", want: 1},
		{
			name:      "text that names a PEM marker inside a line, no pair in the certs directory",
			certAfter: "a comment on -----BEGIN CERTIFICATE----- blocks\n",
			want:      0,
		},
		{
			name:      "a key block that cannot be decoded after the certificate, no pair in the certs directory",
			certAfter: "-----BEGIN RSA PRIVATE KEY-----\n!!!!\n-----END RSA PRIVATE KEY-----\n",
			want:      0,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			keepCertGlobals(t)
			dir := t.TempDir()
			if tt.ownPair {
				writePair(t, filepath.Join(dir, certs.PublicCertFile), filepath.Join(dir, certs.PrivateKeyFile))
			}
			other := t.TempDir()
			certFile, keyFile := filepath.Join(other, "tls.crt"), filepath.Join(other, "tls.key")
			writePair(t, certFile, keyFile)
			appendTo(t, certFile, tt.certAfter)
			appendTo(t, keyFile, tt.keyAfter)
			_, err := tls.LoadX509KeyPair(certFile, keyFile)
			require.NoError(t, err)

			err = loadAllCerts(serverContext(t, map[string]string{
				"certs-dir":       dir,
				"tls-certificate": certFile,
				"tls-key":         keyFile,
			}))
			require.NoError(t, err)
			assert.Len(t, api.GlobalPublicCerts, tt.want)
		})
	}
}

// encryptKey rewrites the PEM key in name as a legacy encrypted PEM block,
// which certs.LoadX509KeyPair decrypts with CONSOLE_CERT_PASSWD and
// tls.LoadX509KeyPair cannot load.
func encryptKey(t *testing.T, name, password string) {
	t.Helper()
	data, err := os.ReadFile(name)
	require.NoError(t, err)
	block, _ := pem.Decode(data)
	require.NotNil(t, block)
	// nolint:staticcheck // ignore SA1019: the legacy form is the one to test
	encrypted, err := x509.EncryptPEMBlock(rand.Reader, block.Type, block.Bytes, []byte(password), x509.PEMCipherAES256)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(name, pem.EncodeToMemory(encrypted), 0o600))
}

func appendTo(t *testing.T, name, content string) {
	t.Helper()
	data, err := os.ReadFile(name)
	require.NoError(t, err)
	writeFile(t, name, string(data)+content)
}

// The domain directories are read only when the certs directory has a pair
// of its own, as before: without one, a domain directory's pair is not
// loaded, whatever it holds, and does not stop the start.
func TestLoadAllCertsReadsDomainDirectoriesOnlyWithItsOwnPair(t *testing.T) {
	keepCertGlobals(t)
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "example.com", certs.PublicCertFile), "not a certificate\n")
	writeFile(t, filepath.Join(dir, "example.com", certs.PrivateKeyFile), "not a key\n")
	var logged []string
	api.LogError = func(msg string, _ ...interface{}) { logged = append(logged, msg) }

	err := loadAllCerts(serverContext(t, map[string]string{"certs-dir": dir}))
	require.NoError(t, err)
	assert.Empty(t, logged)
	assert.Empty(t, api.GlobalPublicCerts)
	assert.Nil(t, api.GlobalTLSCertsManager)
}

// The checks of the pair files stop nothing that loads: a pair whose files
// are symbolic links that can be followed, one in a domain directory, and
// --tls-certificate and --tls-key in double quotes, which the HTTPS
// listener's parser removes.
// As before, a domain directory that may not be searched is skipped, and so
// is a public.crt without a private.key beside it, whatever it is.
func TestLoadAllCertsAcceptsReachablePairs(t *testing.T) {
	tests := []struct {
		name      string
		setup     func(t *testing.T, dir string) map[string]string
		wantCerts int
	}{
		{
			name: "pair files that are symbolic links, and a domain directory",
			setup: func(t *testing.T, dir string) map[string]string {
				data := filepath.Join(dir, "..data")
				writePair(t, filepath.Join(data, "tls.crt"), filepath.Join(data, "tls.key"))
				require.NoError(t, os.Symlink(filepath.Join(data, "tls.crt"), filepath.Join(dir, certs.PublicCertFile)))
				require.NoError(t, os.Symlink(filepath.Join(data, "tls.key"), filepath.Join(dir, certs.PrivateKeyFile)))
				writePair(t, filepath.Join(dir, "example.com", certs.PublicCertFile), filepath.Join(dir, "example.com", certs.PrivateKeyFile))
				return nil
			},
			wantCerts: 1,
		},
		{
			name: "a valid pair, and a domain directory with a directory named public.crt and no private.key",
			setup: func(t *testing.T, dir string) map[string]string {
				writePair(t, filepath.Join(dir, certs.PublicCertFile), filepath.Join(dir, certs.PrivateKeyFile))
				require.NoError(t, os.MkdirAll(filepath.Join(dir, "example.com", certs.PublicCertFile), 0o700))
				return nil
			},
			wantCerts: 1,
		},
		{
			name: "a public.crt that is a symbolic link to nothing, and no private.key",
			setup: func(t *testing.T, dir string) map[string]string {
				require.NoError(t, os.Symlink(filepath.Join(dir, "missing"), filepath.Join(dir, certs.PublicCertFile)))
				return nil
			},
			wantCerts: 0,
		},
		{
			name: "a valid pair, and --tls-certificate and --tls-key in double quotes, as go-flags reads them",
			setup: func(t *testing.T, dir string) map[string]string {
				writePair(t, filepath.Join(dir, certs.PublicCertFile), filepath.Join(dir, certs.PrivateKeyFile))
				other := t.TempDir()
				writePair(t, filepath.Join(other, "tls.crt"), filepath.Join(other, "tls.key"))
				return map[string]string{
					"tls-certificate": `"` + filepath.Join(other, "tls.crt") + `"`,
					"tls-key":         `"` + filepath.Join(other, "tls.key") + `"`,
				}
			},
			// As on the base, a quoted value usually names no file for the
			// manager and the public certificates: only the listener loads
			// the pair.
			wantCerts: 1,
		},
		{
			name: "a valid pair, and a domain directory that may not be searched",
			setup: func(t *testing.T, dir string) map[string]string {
				skipAsRoot(t)
				writePair(t, filepath.Join(dir, certs.PublicCertFile), filepath.Join(dir, certs.PrivateKeyFile))
				require.NoError(t, os.Mkdir(filepath.Join(dir, "lost+found"), 0o700))
				denyUntilCleanup(t, filepath.Join(dir, "lost+found"), 0)
				return nil
			},
			wantCerts: 1,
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

			require.NoError(t, loadAllCerts(serverContext(t, flags)))
			assert.Len(t, api.GlobalPublicCerts, tt.wantCerts)
		})
	}
}

// A --tls-certificate whose chain does not parse stops the start when the
// certs directory gives no certificate, since the HTTPS listener would not
// be started, or would serve the chain without the block that encoding/pem
// skips; beside a pair of the certs directory it is left as before.
func TestLoadAllCertsWithAChainThatDoesNotParse(t *testing.T) {
	intermediates := map[string]string{
		"DER that does not parse":     "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n",
		"base64 that does not decode": "-----BEGIN CERTIFICATE-----\n!!!!\n-----END CERTIFICATE-----\n",
		"no end line":                 "-----BEGIN CERTIFICATE-----\nAAAA\n",
	}
	for what, intermediate := range intermediates {
		for _, before := range []bool{false, true} {
			for _, withPair := range []bool{false, true} {
				name := fmt.Sprintf("%s, before a certificate that parses: %v, pair in the certs directory: %v",
					what, before, withPair)
				t.Run(name, func(t *testing.T) {
					testChainThatDoesNotParse(t, intermediate, before, withPair, false)
				})
			}
		}
		t.Run(what+", key given in quotes", func(t *testing.T) {
			testChainThatDoesNotParse(t, intermediate, false, false, true)
		})
	}
}

// testChainThatDoesNotParse writes a pair whose certificate file has
// intermediate after the leaf, and, with before, the leaf once more after
// it, which encoding/pem then reads in place of a block it cannot decode.
// With quotedKey the key is given in double quotes, which the listener
// removes, so that only the key names no file for the manager.
func testChainThatDoesNotParse(t *testing.T, intermediate string, before, withPair, quotedKey bool) {
	t.Helper()
	keepCertGlobals(t)
	dir := t.TempDir()
	certsDir := filepath.Join(dir, "certs")
	require.NoError(t, os.Mkdir(certsDir, 0o700))
	if withPair {
		writePair(t, filepath.Join(certsDir, "public.crt"), filepath.Join(certsDir, "private.key"))
	}
	certFile, keyFile := filepath.Join(dir, "tls.crt"), filepath.Join(dir, "tls.key")
	writePair(t, certFile, keyFile)
	leaf, err := os.ReadFile(certFile)
	require.NoError(t, err)
	chain := string(leaf) + intermediate
	if before {
		chain += string(leaf)
	}
	writeFile(t, certFile, chain)
	keyFlag := keyFile
	if quotedKey {
		keyFlag = `"` + keyFile + `"`
	}

	err = loadAllCerts(serverContext(t, map[string]string{
		"certs-dir":       certsDir,
		"tls-certificate": certFile,
		"tls-key":         keyFlag,
	}))
	if withPair {
		require.NoError(t, err)
		return
	}
	require.Error(t, err)
	assert.Contains(t, err.Error(), "unable to load TLS certificate '"+certFile+"'")
}

// A value given in double quotes beside a pair of the certs directory is
// logged and the rest is not loaded, as on the base, which returned the
// manager's error: --tls-ca is left out also when the value is two double
// quotes alone, which is empty without them.
func TestQuotedValueBesideAPairLeavesTheCAOut(t *testing.T) {
	for _, key := range []string{`""`, "quoted", "unquoted"} {
		t.Run(key, func(t *testing.T) {
			keepCertGlobals(t)
			dir := t.TempDir()
			writePair(t, filepath.Join(dir, certs.PublicCertFile), filepath.Join(dir, certs.PrivateKeyFile))
			other := t.TempDir()
			certFile, keyFile := filepath.Join(other, "tls.crt"), filepath.Join(other, "tls.key")
			writePair(t, certFile, keyFile)
			caFile := filepath.Join(other, "ca.crt")
			ca := writePair(t, caFile, filepath.Join(other, "ca.key"))
			keyFlag := map[string]string{`""`: `""`, "quoted": `"` + keyFile + `"`, "unquoted": keyFile}[key]

			require.NoError(t, loadAllCerts(serverContext(t, map[string]string{
				"certs-dir":       dir,
				"tls-certificate": certFile,
				"tls-key":         keyFlag,
				"tls-ca":          caFile,
			})))
			_, err := ca.Verify(x509.VerifyOptions{Roots: api.GlobalRootCAs})
			if key == "unquoted" {
				require.NoError(t, err, "the control case loads --tls-ca")
				return
			}
			require.Error(t, err, "--tls-ca was loaded")
		})
	}
}

// A certificate given in double quotes is read with its quotes, as on the
// base. Where a file has that name, its blocks are checked as those of a
// name given without quotes, since they are the ones that turn HTTPS on.
func TestQuotedCertificateThatNamesAFileIsChecked(t *testing.T) {
	keepCertGlobals(t)
	dir := t.TempDir()
	t.Chdir(dir)
	writePair(t, "tls.crt", "tls.key")
	leaf, err := os.ReadFile("tls.crt")
	require.NoError(t, err)
	writeFile(t, `"tls.crt"`, string(leaf)+"-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"+string(leaf))

	err = loadAllCerts(serverContext(t, map[string]string{
		"certs-dir":       filepath.Join(dir, "certs"),
		"tls-certificate": `"tls.crt"`,
		"tls-key":         "tls.key",
	}))
	require.Error(t, err)
	assert.Contains(t, err.Error(), `unable to load TLS certificate '"tls.crt"'`)
}

// A certificate block at the start of the file with space before it is
// read by the parse of the public certificates, which trims the space, and
// not by the listener: one that does not parse stops the start too.
func TestLoadAllCertsWithAnIndentedFirstBlockThatDoesNotParse(t *testing.T) {
	keepCertGlobals(t)
	dir := t.TempDir()
	certFile, keyFile := filepath.Join(dir, "tls.crt"), filepath.Join(dir, "tls.key")
	writePair(t, certFile, keyFile)
	leaf, err := os.ReadFile(certFile)
	require.NoError(t, err)
	writeFile(t, certFile, " -----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"+string(leaf))
	_, err = tls.LoadX509KeyPair(certFile, keyFile)
	require.NoError(t, err, "the listener skips the indented block")

	err = loadAllCerts(serverContext(t, map[string]string{
		"certs-dir":       filepath.Join(dir, "certs"),
		"tls-certificate": certFile,
		"tls-key":         keyFile,
	}))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "unable to load TLS certificate '"+certFile+"'")
}
