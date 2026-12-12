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
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/jessevdk/go-flags"
	"github.com/minio/console/api"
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

// A pair that can be read once only, such as a pipe, is read by the
// listener alone: neither loadAllCerts nor checkListenerPair opens it.
func TestPairInAPipeIsLeftToTheListener(t *testing.T) {
	keepCertGlobals(t)
	for _, name := range []string{"TLS_CERTIFICATE", "TLS_PRIVATE_KEY"} {
		t.Setenv(name, "")
		require.NoError(t, os.Unsetenv(name))
	}
	dir := t.TempDir()
	certFile, keyFile := filepath.Join(dir, "tls.crt"), filepath.Join(dir, "tls.key")
	writePair(t, certFile, keyFile)
	key, err := os.ReadFile(keyFile)
	require.NoError(t, err)
	pipe := filepath.Join(dir, "key.pipe")
	require.NoError(t, syscall.Mkfifo(pipe, 0o600))

	// The writer's open blocks until a reader opens the pipe.
	written := make(chan error, 1)
	go func() { written <- os.WriteFile(pipe, key, 0o600) }()

	certsDir := filepath.Join(dir, "certs")
	require.NoError(t, loadAllCerts(serverContext(t, map[string]string{
		"certs-dir":       certsDir,
		"tls-certificate": certFile,
		"tls-key":         pipe,
	})))

	server := &api.Server{}
	_, err = flags.NewParser(server, flags.None).ParseArgs([]string{"--tls-certificate", certFile, "--tls-key", pipe})
	require.NoError(t, err)
	server.EnabledListeners = []string{"http", "https"}
	require.NoError(t, checkListenerPair(server))

	// The key is still in the pipe for the listener.
	read := make(chan []byte, 1)
	go func() {
		data, _ := os.ReadFile(pipe)
		read <- data
	}()
	select {
	case data := <-read:
		assert.Equal(t, key, data)
	case <-time.After(10 * time.Second):
		t.Fatal("the key was read from the pipe before the listener")
	}
	require.NoError(t, <-written)
}

// When the key is a pipe, the certificate is still read alone, and one
// that fails to load stops the start, without opening the pipe.
func TestCertificateBesideAPipeKeyIsChecked(t *testing.T) {
	tests := []struct {
		name string
		// cert returns the --tls-certificate path, written into dir.
		cert func(t *testing.T, dir string) string
		want string
	}{
		{
			name: "a directory",
			cert: func(t *testing.T, dir string) string { return dir },
			want: "is a directory",
		},
		{
			name: "a file with no certificate in it",
			cert: func(t *testing.T, dir string) string {
				name := filepath.Join(dir, "bad.crt")
				writeFile(t, name, "not a certificate\n")
				return name
			},
			want: "holds no certificate PEM block",
		},
		{
			name: "a CERTIFICATE block that does not parse",
			cert: func(t *testing.T, dir string) string {
				name := filepath.Join(dir, "bad.crt")
				writeFile(t, name, "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n")
				return name
			},
			want: "x509:",
		},
		{
			name: "a file that is not there",
			cert: func(_ *testing.T, dir string) string { return filepath.Join(dir, "missing.crt") },
			want: "no such file or directory",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			keepCertGlobals(t)
			for _, name := range []string{"TLS_CERTIFICATE", "TLS_PRIVATE_KEY"} {
				t.Setenv(name, "")
				require.NoError(t, os.Unsetenv(name))
			}
			dir := t.TempDir()
			pipe := filepath.Join(dir, "key.pipe")
			require.NoError(t, syscall.Mkfifo(pipe, 0o600))
			cert := tt.cert(t, dir)

			err := loadAllCerts(serverContext(t, map[string]string{
				"certs-dir":       filepath.Join(dir, "certs"),
				"tls-certificate": cert,
				"tls-key":         pipe,
			}))
			require.Error(t, err)
			assert.Contains(t, err.Error(), "unable to load TLS certificate '")
			assert.Contains(t, err.Error(), tt.want)

			server := &api.Server{}
			_, err = flags.NewParser(server, flags.None).ParseArgs([]string{"--tls-certificate", cert, "--tls-key", pipe})
			require.NoError(t, err)
			server.EnabledListeners = []string{"http", "https"}
			err = checkListenerPair(server)
			require.Error(t, err)
			assert.Contains(t, err.Error(), tt.want)
		})
	}
}

// When the certificate is a pipe, the key is still read alone, and one
// that fails to load stops the start, without opening the pipe.
func TestKeyBesideAPipeCertificateIsChecked(t *testing.T) {
	for name, content := range map[string]string{
		"no private key in it":                  "not a key\n",
		"a key block that does not parse":       "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n",
		"an X25519 key, which TLS does not use": x25519Key(t),
	} {
		t.Run(name, func(t *testing.T) {
			keepCertGlobals(t)
			for _, name := range []string{"TLS_CERTIFICATE", "TLS_PRIVATE_KEY"} {
				t.Setenv(name, "")
				require.NoError(t, os.Unsetenv(name))
			}
			dir := t.TempDir()
			pipe := filepath.Join(dir, "cert.pipe")
			require.NoError(t, syscall.Mkfifo(pipe, 0o600))
			key := filepath.Join(dir, "bad.key")
			writeFile(t, key, content)

			server := &api.Server{}
			_, err := flags.NewParser(server, flags.None).ParseArgs([]string{"--tls-certificate", pipe, "--tls-key", key})
			require.NoError(t, err)
			server.EnabledListeners = []string{"http", "https"}
			err = checkListenerPair(server)
			require.Error(t, err)
			assert.Contains(t, err.Error(), "unable to load TLS certificate '")
		})
	}
}

// x25519Key returns a PKCS #8 X25519 private key in PEM form: a key that
// x509 parses and tls.X509KeyPair refuses.
func x25519Key(t *testing.T) string {
	t.Helper()
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	require.NoError(t, err)
	der, err := x509.MarshalPKCS8PrivateKey(key)
	require.NoError(t, err)
	return string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
}

// A pipe behind a quoted --tls-key, beside a pair of the certs directory,
// is not read by the manager: the base gave it the quoted path, which named
// no file, logged the manager's error and went on, and nothing read the pipe
// before the listener.
func TestQuotedPipeKeyIsLeftToTheListener(t *testing.T) {
	keepCertGlobals(t)
	dir := t.TempDir()
	certsDir := filepath.Join(dir, "certs")
	require.NoError(t, os.Mkdir(certsDir, 0o700))
	writePair(t, filepath.Join(certsDir, "public.crt"), filepath.Join(certsDir, "private.key"))
	certFile, keyFile := filepath.Join(dir, "tls.crt"), filepath.Join(dir, "tls.key")
	writePair(t, certFile, keyFile)
	key, err := os.ReadFile(keyFile)
	require.NoError(t, err)
	pipe := filepath.Join(dir, "key.pipe")
	require.NoError(t, syscall.Mkfifo(pipe, 0o600))

	written := make(chan error, 1)
	go func() { written <- os.WriteFile(pipe, key, 0o600) }()

	require.NoError(t, loadAllCerts(serverContext(t, map[string]string{
		"certs-dir":       certsDir,
		"tls-certificate": certFile,
		"tls-key":         strconv.Quote(pipe),
	})))

	read := make(chan []byte, 1)
	go func() {
		data, _ := os.ReadFile(pipe)
		read <- data
	}()
	select {
	case data := <-read:
		assert.Equal(t, key, data)
	case <-time.After(10 * time.Second):
		t.Fatal("the key was read from the pipe before the listener")
	}
	require.NoError(t, <-written)
}

// A quoted pipe key beside a regular --tls-certificate, with no pair in the
// certs directory, leaves the pipe unread, and the certificate still enables
// the HTTPS listener, as on the base.
func TestQuotedPipeKeyKeepsTheCertificate(t *testing.T) {
	keepCertGlobals(t)
	dir := t.TempDir()
	certFile, keyFile := filepath.Join(dir, "tls.crt"), filepath.Join(dir, "tls.key")
	writePair(t, certFile, keyFile)
	key, err := os.ReadFile(keyFile)
	require.NoError(t, err)
	pipe := filepath.Join(dir, "key.pipe")
	require.NoError(t, syscall.Mkfifo(pipe, 0o600))

	written := make(chan error, 1)
	go func() { written <- os.WriteFile(pipe, key, 0o600) }()

	require.NoError(t, loadAllCerts(serverContext(t, map[string]string{
		"certs-dir":       filepath.Join(dir, "certs"),
		"tls-certificate": certFile,
		"tls-key":         strconv.Quote(pipe),
	})))
	assert.Len(t, api.GlobalPublicCerts, 1)

	read := make(chan []byte, 1)
	go func() {
		data, _ := os.ReadFile(pipe)
		read <- data
	}()
	select {
	case data := <-read:
		assert.Equal(t, key, data)
	case <-time.After(10 * time.Second):
		t.Fatal("the key was read from the pipe before the listener")
	}
	require.NoError(t, <-written)
}

// A pipe given as --tls-certificate is read once, where the base read it:
// a certificate with text after it, which leaves the console on HTTP alone
// as before, does not make the console wait for a second writer.
func TestPipeCertificateIsReadOnce(t *testing.T) {
	keepCertGlobals(t)
	dir := t.TempDir()
	certFile, keyFile := filepath.Join(dir, "tls.crt"), filepath.Join(dir, "tls.key")
	writePair(t, certFile, keyFile)
	cert, err := os.ReadFile(certFile)
	require.NoError(t, err)
	pipe := filepath.Join(dir, "cert.pipe")
	require.NoError(t, syscall.Mkfifo(pipe, 0o600))

	written := make(chan error, 1)
	go func() { written <- os.WriteFile(pipe, append(cert, "a comment\n"...), 0o600) }()

	done := make(chan error, 1)
	go func() {
		done <- loadAllCerts(serverContext(t, map[string]string{
			"certs-dir":       filepath.Join(dir, "certs"),
			"tls-certificate": pipe,
			"tls-key":         keyFile,
		}))
	}()
	select {
	case err := <-done:
		require.NoError(t, err)
	case <-time.After(10 * time.Second):
		t.Fatal("loadAllCerts waits on the certificate pipe")
	}
	require.NoError(t, <-written)
	assert.Empty(t, api.GlobalPublicCerts)
}

// A pipe given as --tls-certificate whose writer sends nothing holds no
// certificate: it stops the start, instead of leaving the console on HTTP
// alone without a word, and it is still read once.
func TestEmptyPipeCertificateStopsTheStart(t *testing.T) {
	keepCertGlobals(t)
	dir := t.TempDir()
	certFile, keyFile := filepath.Join(dir, "tls.crt"), filepath.Join(dir, "tls.key")
	writePair(t, certFile, keyFile)
	pipe := filepath.Join(dir, "cert.pipe")
	require.NoError(t, syscall.Mkfifo(pipe, 0o600))

	written := make(chan error, 1)
	go func() { written <- os.WriteFile(pipe, nil, 0o600) }()

	done := make(chan error, 1)
	go func() {
		done <- loadAllCerts(serverContext(t, map[string]string{
			"certs-dir":       filepath.Join(dir, "certs"),
			"tls-certificate": pipe,
			"tls-key":         keyFile,
		}))
	}()
	select {
	case err := <-done:
		require.Error(t, err)
		assert.Contains(t, err.Error(), "unable to load TLS certificate '"+pipe+"': it holds no certificate")
	case <-time.After(10 * time.Second):
		t.Fatal("loadAllCerts waits on the certificate pipe")
	}
	require.NoError(t, <-written)
	assert.Empty(t, api.GlobalPublicCerts)
}

// A certificate given in double quotes is read with its quotes, as on the
// base. Where a file has that name, its blocks are checked as those of a
// name given without quotes, since they are the ones that turn HTTPS on.
// The name holds double quotes, which Windows does not allow.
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

// A file named by a quoted certificate that is there and cannot be read
// stops the start, instead of leaving the console on HTTP alone.
func TestQuotedCertificateThatNamesAnUnreadableFileStops(t *testing.T) {
	skipAsRoot(t)
	keepCertGlobals(t)
	dir := t.TempDir()
	t.Chdir(dir)
	writePair(t, "tls.crt", "tls.key")
	leaf, err := os.ReadFile("tls.crt")
	require.NoError(t, err)
	writeFile(t, `"tls.crt"`, string(leaf))
	require.NoError(t, os.Chmod(`"tls.crt"`, 0))

	err = loadAllCerts(serverContext(t, map[string]string{
		"certs-dir":       filepath.Join(dir, "certs"),
		"tls-certificate": `"tls.crt"`,
		"tls-key":         "tls.key",
	}))
	require.Error(t, err)
	assert.Contains(t, err.Error(), `unable to load TLS certificate '"tls.crt"'`)
	assert.Empty(t, api.GlobalPublicCerts)
}

// The parse of the public certificates takes a certificate under any PEM
// label, as certs.ParsePublicCertFile does: one labeled "X509 CERTIFICATE",
// whose blocks the block check decodes and parses as it does those labeled
// "CERTIFICATE", still turns HTTPS on as on the base. The
// test guards against a stop where the base went on, so it passes on the
// base too.
func TestQuotedCertificateWithAnotherLabelIsTaken(t *testing.T) {
	keepCertGlobals(t)
	dir := t.TempDir()
	t.Chdir(dir)
	writePair(t, "tls.crt", "tls.key")
	leaf, err := os.ReadFile("tls.crt")
	require.NoError(t, err)
	block, _ := pem.Decode(leaf)
	require.NotNil(t, block)
	writeFile(t, `"tls.crt"`, string(pem.EncodeToMemory(&pem.Block{Type: "X509 CERTIFICATE", Bytes: block.Bytes})))

	require.NoError(t, loadAllCerts(serverContext(t, map[string]string{
		"certs-dir":       filepath.Join(dir, "certs"),
		"tls-certificate": `"tls.crt"`,
		"tls-key":         "tls.key",
	})))
	assert.Len(t, api.GlobalPublicCerts, 1)
}

// A quoted certificate whose literal name is a symbolic link to a path that
// is not there stops the start: the name is there and cannot be read.
func TestQuotedCertificateThatNamesADanglingLinkStops(t *testing.T) {
	keepCertGlobals(t)
	dir := t.TempDir()
	t.Chdir(dir)
	writePair(t, "tls.crt", "tls.key")
	require.NoError(t, os.Symlink(filepath.Join(dir, "missing.crt"), `"tls.crt"`))

	err := loadAllCerts(serverContext(t, map[string]string{
		"certs-dir":       filepath.Join(dir, "certs"),
		"tls-certificate": `"tls.crt"`,
		"tls-key":         "tls.key",
	}))
	require.Error(t, err)
	assert.Contains(t, err.Error(), `unable to load TLS certificate '"tls.crt"'`)
}

// A quoted certificate whose literal name cannot be there, being longer
// than a file name may be, is left out as on the base: the pair loads
// without the quotes, the list of certificates that turns HTTPS on stays
// empty, and the start goes on, on HTTP alone. The test guards
// against a stop where the base went on, so it passes on the base too.
func TestQuotedCertificateWithANameTooLongGoesOn(t *testing.T) {
	keepCertGlobals(t)
	dir := t.TempDir()
	t.Chdir(dir)
	name := strings.Repeat("c", 251) + ".crt"
	writePair(t, name, "tls.key")

	require.NoError(t, loadAllCerts(serverContext(t, map[string]string{
		"certs-dir":       filepath.Join(dir, "certs"),
		"tls-certificate": `"` + name + `"`,
		"tls-key":         "tls.key",
	})))
	assert.Empty(t, api.GlobalPublicCerts)
}

// A quoted certificate whose file holds a public key alone, and no
// certificate, stops the start: the parse of the public certificates fails
// on it, and the console would otherwise go on HTTP alone without a word.
// It runs through a pipe, read once, as a regular file would be.
func TestQuotedCertificateWithAPublicKeyAloneStops(t *testing.T) {
	keepCertGlobals(t)
	dir := t.TempDir()
	t.Chdir(dir)
	writePair(t, "tls.crt", "tls.key")
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	der, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	require.NoError(t, err)
	require.NoError(t, syscall.Mkfifo(`"tls.crt"`, 0o600))
	go func() {
		f, err := os.OpenFile(`"tls.crt"`, os.O_WRONLY, 0)
		if err != nil {
			return
		}
		defer f.Close()
		_ = pem.Encode(f, &pem.Block{Type: "PUBLIC KEY", Bytes: der})
	}()

	done := make(chan error, 1)
	go func() {
		done <- loadAllCerts(serverContext(t, map[string]string{
			"certs-dir":       filepath.Join(dir, "certs"),
			"tls-certificate": strconv.Quote("tls.crt"),
			"tls-key":         "tls.key",
		}))
	}()
	select {
	case err := <-done:
		require.Error(t, err)
		assert.Contains(t, err.Error(), "it holds no certificate")
	case <-time.After(10 * time.Second):
		t.Fatal("loadAllCerts waits on the certificate pipe")
	}
	assert.Empty(t, api.GlobalPublicCerts)
}

// A quoted certificate whose regular file holds a public key alone stops
// the start the same way.
func TestQuotedCertificateFileWithAPublicKeyAloneStops(t *testing.T) {
	keepCertGlobals(t)
	dir := t.TempDir()
	t.Chdir(dir)
	writePair(t, "tls.crt", "tls.key")
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	der, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(`"tls.crt"`, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}), 0o600))

	err = loadAllCerts(serverContext(t, map[string]string{
		"certs-dir":       filepath.Join(dir, "certs"),
		"tls-certificate": strconv.Quote("tls.crt"),
		"tls-key":         "tls.key",
	}))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "it holds no certificate")
	assert.Empty(t, api.GlobalPublicCerts)
}

// A quoted certificate whose literal name runs through a regular file, as
// `"tls/server.crt"` does where a file is named `"tls`, cannot be there, and
// is left out as on the base: the pair loads without the quotes, the list
// of certificates that turns HTTPS on stays empty, and the start goes on,
// on HTTP alone. The test guards against a stop where the
// base went on, so it passes on the base too.
func TestQuotedCertificateUnderARegularFileGoesOn(t *testing.T) {
	keepCertGlobals(t)
	dir := t.TempDir()
	t.Chdir(dir)
	require.NoError(t, os.Mkdir("tls", 0o700))
	writePair(t, filepath.Join("tls", "server.crt"), "tls.key")
	require.NoError(t, os.WriteFile(`"tls`, []byte("not a directory"), 0o600))

	require.NoError(t, loadAllCerts(serverContext(t, map[string]string{
		"certs-dir":       filepath.Join(dir, "certs"),
		"tls-certificate": strconv.Quote(filepath.Join("tls", "server.crt")),
		"tls-key":         "tls.key",
	})))
	assert.Empty(t, api.GlobalPublicCerts)
}

// A quoted certificate whose literal name runs through a symbolic link that
// points at itself cannot be there either, and is left out as on the base.
// The test guards against a stop where the base went on, so it passes on
// the base too.
func TestQuotedCertificateInALoopOfLinksGoesOn(t *testing.T) {
	keepCertGlobals(t)
	dir := t.TempDir()
	t.Chdir(dir)
	require.NoError(t, os.Mkdir("tls", 0o700))
	writePair(t, filepath.Join("tls", "server.crt"), "tls.key")
	require.NoError(t, os.Symlink(`"tls`, `"tls`))

	require.NoError(t, loadAllCerts(serverContext(t, map[string]string{
		"certs-dir":       filepath.Join(dir, "certs"),
		"tls-certificate": strconv.Quote(filepath.Join("tls", "server.crt")),
		"tls-key":         "tls.key",
	})))
	assert.Empty(t, api.GlobalPublicCerts)
}

// A certificate under another PEM label with text after it is left out of
// the public certificates as on the base, which leaves the console on HTTP:
// the file holds a PEM block, so it does not stop the start. The test
// guards against a stop where the base went on, so it passes on the base
// too.
func TestQuotedCertificateWithAnotherLabelAndTextAfterGoesOn(t *testing.T) {
	keepCertGlobals(t)
	dir := t.TempDir()
	t.Chdir(dir)
	writePair(t, "tls.crt", "tls.key")
	leaf, err := os.ReadFile("tls.crt")
	require.NoError(t, err)
	block, _ := pem.Decode(leaf)
	require.NotNil(t, block)
	writeFile(t, `"tls.crt"`, string(pem.EncodeToMemory(&pem.Block{Type: "X509 CERTIFICATE", Bytes: block.Bytes}))+"a comment\n")

	require.NoError(t, loadAllCerts(serverContext(t, map[string]string{
		"certs-dir":       filepath.Join(dir, "certs"),
		"tls-certificate": `"tls.crt"`,
		"tls-key":         "tls.key",
	})))
	assert.Empty(t, api.GlobalPublicCerts)
}

// A quoted certificate whose literal name is in a directory that may not
// be searched stops the start: the name cannot be looked up, which is not
// the same as a name that is not there.
func TestQuotedCertificateInADirectoryThatMayNotBeSearchedStops(t *testing.T) {
	skipAsRoot(t)
	keepCertGlobals(t)
	dir := t.TempDir()
	t.Chdir(dir)
	writePair(t, filepath.Join("tls", "server.crt"), "tls.key")
	leaf, err := os.ReadFile(filepath.Join("tls", "server.crt"))
	require.NoError(t, err)
	writeFile(t, filepath.Join(`"tls`, `server.crt"`), string(leaf))
	denyUntilCleanup(t, `"tls`, 0o600)

	err = loadAllCerts(serverContext(t, map[string]string{
		"certs-dir":       filepath.Join(dir, "certs"),
		"tls-certificate": `"tls/server.crt"`,
		"tls-key":         "tls.key",
	}))
	require.Error(t, err)
	assert.Contains(t, err.Error(), `unable to load TLS certificate '"tls/server.crt"'`)
}

// A certificate labeled "X509 CERTIFICATE" with space before it is taken
// by the parse of the public certificates, which trims the space, and turns
// HTTPS on as on the base. The test guards against a stop where the base
// went on, so it passes on the base too.
func TestQuotedCertificateWithAnotherLabelAndSpaceBeforeIsTaken(t *testing.T) {
	keepCertGlobals(t)
	dir := t.TempDir()
	t.Chdir(dir)
	writePair(t, "tls.crt", "tls.key")
	leaf, err := os.ReadFile("tls.crt")
	require.NoError(t, err)
	block, _ := pem.Decode(leaf)
	require.NotNil(t, block)
	writeFile(t, `"tls.crt"`, " "+string(pem.EncodeToMemory(&pem.Block{Type: "X509 CERTIFICATE", Bytes: block.Bytes})))

	require.NoError(t, loadAllCerts(serverContext(t, map[string]string{
		"certs-dir":       filepath.Join(dir, "certs"),
		"tls-certificate": `"tls.crt"`,
		"tls-key":         "tls.key",
	})))
	assert.Len(t, api.GlobalPublicCerts, 1)
}

// A block labeled "X509 CERTIFICATE" that does not parse stops the start,
// as a block labeled "CERTIFICATE" does.
func TestQuotedCertificateWithAnotherLabelThatDoesNotParseStops(t *testing.T) {
	keepCertGlobals(t)
	dir := t.TempDir()
	t.Chdir(dir)
	writePair(t, "tls.crt", "tls.key")
	writeFile(t, `"tls.crt"`, string(pem.EncodeToMemory(&pem.Block{Type: "X509 CERTIFICATE", Bytes: []byte("not DER")})))

	err := loadAllCerts(serverContext(t, map[string]string{
		"certs-dir":       filepath.Join(dir, "certs"),
		"tls-certificate": `"tls.crt"`,
		"tls-key":         "tls.key",
	}))
	require.Error(t, err)
	assert.Contains(t, err.Error(), `unable to load TLS certificate '"tls.crt"'`)
}
