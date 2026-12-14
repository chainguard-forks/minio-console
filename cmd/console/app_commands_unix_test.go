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

// A certificate in a pipe is read for the console's public certificates, as
// before, and then again by the listener: when that first read finds no
// certificate, the error is left to the listener.
func TestPipeCertificateThatSendsNothingIsLeftToTheListener(t *testing.T) {
	keepCertGlobals(t)
	dir := t.TempDir()
	keyFile := filepath.Join(dir, "tls.key")
	writePair(t, filepath.Join(dir, "tls.crt"), keyFile)
	pipe := filepath.Join(dir, "cert.pipe")
	require.NoError(t, syscall.Mkfifo(pipe, 0o600))

	// The writer's open blocks until a reader opens the pipe.
	written := make(chan error, 1)
	go func() { written <- os.WriteFile(pipe, nil, 0o600) }()

	require.NoError(t, loadAllCerts(serverContext(t, map[string]string{
		"certs-dir":       filepath.Join(dir, "certs"),
		"tls-certificate": pipe,
		"tls-key":         keyFile,
	})))
	select {
	case err := <-written:
		require.NoError(t, err)
	case <-time.After(10 * time.Second):
		t.Fatal("the pipe was not read")
	}
	assert.Empty(t, api.GlobalPublicCerts)
}

// A CAs path that is a named pipe stops the start without being read: the
// start does not wait for a writer.
func TestStartServerStopsOnCAsPathThatIsAPipe(t *testing.T) {
	keepCertGlobals(t)
	dir := t.TempDir()
	require.NoError(t, syscall.Mkfifo(filepath.Join(dir, certs.CertsCADir), 0o600))

	done := make(chan error, 1)
	go func() { done <- StartServer(serverContext(t, map[string]string{"certs-dir": dir})) }()
	select {
	case err := <-done:
		require.Error(t, err)
		assert.Contains(t, err.Error(), "is neither a file nor a directory")
	case <-time.After(10 * time.Second):
		t.Fatal("the start waits on the CAs pipe")
	}
}

// A CAs path that is a block device stops the start without being read. The
// test links the CAs path to a block device of the system, and is skipped
// where it finds none that this user cannot open.
func TestStartServerStopsOnCAsPathThatIsABlockDevice(t *testing.T) {
	var device string
	entries, _ := os.ReadDir("/dev")
	for _, e := range entries {
		info, err := os.Stat(filepath.Join("/dev", e.Name()))
		if err == nil && info.Mode()&os.ModeDevice != 0 && info.Mode()&os.ModeCharDevice == 0 {
			device = filepath.Join("/dev", e.Name())
			break
		}
	}
	if device == "" {
		t.Skip("no block device in /dev")
	}
	// Code without the guard would read the whole device; it is safe to run
	// only where the device cannot be opened.
	if f, err := os.Open(device); err == nil {
		f.Close()
		t.Skipf("%s can be opened by this user", device)
	}
	keepCertGlobals(t)
	dir := t.TempDir()
	require.NoError(t, os.Symlink(device, filepath.Join(dir, certs.CertsCADir)))

	err := StartServer(serverContext(t, map[string]string{"certs-dir": dir}))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "is neither a file nor a directory")
}
