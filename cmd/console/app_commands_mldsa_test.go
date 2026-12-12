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

//go:build go1.27 && unix

package main

import (
	"crypto/mldsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/jessevdk/go-flags"
	"github.com/minio/console/api"
	"github.com/minio/console/pkg/certs"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// With Go 1.27 tls.X509KeyPair takes an ML-DSA key in PKCS #8, so the key
// checked beside a certificate in a pipe may be one.
func TestMLDSAKeyBesideAPipeCertificateIsAccepted(t *testing.T) {
	key, err := mldsa.GenerateKey(mldsa.MLDSA65())
	require.NoError(t, err)
	der, err := x509.MarshalPKCS8PrivateKey(key)
	require.NoError(t, err)
	name := filepath.Join(t.TempDir(), "tls.key")
	require.NoError(t, os.WriteFile(name, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600))
	require.NoError(t, checkKeyFile(name))
}

// The start as the review put it: a pair in the certs directory, and
// TLS_CERTIFICATE naming a pipe that gives an ML-DSA certificate beside
// TLS_PRIVATE_KEY naming its key. The console loads both and leaves the
// pipe to the HTTPS listener, which then loads the pair.
func TestMLDSAPairWithAPipeCertificateStarts(t *testing.T) {
	keepCertGlobals(t)
	dir := t.TempDir()
	certsDir := filepath.Join(dir, "certs")
	writePair(t, filepath.Join(certsDir, certs.PublicCertFile), filepath.Join(certsDir, certs.PrivateKeyFile))

	key, err := mldsa.GenerateKey(mldsa.MLDSA65())
	require.NoError(t, err)
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "localhost"},
		DNSNames:     []string{"localhost"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(nil, template, template, key.Public(), key)
	require.NoError(t, err)
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	require.NoError(t, err)
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	keyFile := filepath.Join(dir, "tls.key")
	require.NoError(t, os.WriteFile(keyFile, keyPEM, 0o600))
	_, err = tls.X509KeyPair(certPEM, keyPEM)
	require.NoError(t, err, "this Go's TLS takes an ML-DSA pair")

	pipe := filepath.Join(dir, "cert.pipe")
	require.NoError(t, syscall.Mkfifo(pipe, 0o600))
	t.Setenv("TLS_CERTIFICATE", pipe)
	t.Setenv("TLS_PRIVATE_KEY", keyFile)

	// Neither step may open the pipe, which has no writer yet: one that
	// did would wait, and the test would fail on the timeout.
	server := &api.Server{}
	checked := make(chan error, 1)
	go func() {
		if err := loadAllCerts(serverContext(t, map[string]string{"certs-dir": certsDir})); err != nil {
			checked <- err
			return
		}
		if _, err := flags.NewParser(server, flags.None).ParseArgs(nil); err != nil {
			checked <- err
			return
		}
		server.EnabledListeners = []string{"http", "https"}
		checked <- checkListenerPair(server)
	}()
	select {
	case err = <-checked:
		require.NoError(t, err)
	case <-time.After(10 * time.Second):
		t.Fatal("the start waits on the certificate pipe")
	}

	// The pipe is still unread: the listener's load gets the certificate.
	written := make(chan error, 1)
	go func() { written <- os.WriteFile(pipe, certPEM, 0o600) }()
	loaded := make(chan error, 1)
	go func() {
		_, err := tls.LoadX509KeyPair(pipe, keyFile)
		loaded <- err
	}()
	select {
	case err = <-loaded:
		require.NoError(t, err)
	case <-time.After(10 * time.Second):
		t.Fatal("the listener's load of the pipe does not finish")
	}
	require.NoError(t, <-written)
	assert.Equal(t, string(server.TLSCertificate), pipe)
}
