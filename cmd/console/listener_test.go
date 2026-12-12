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
	"os"
	"path/filepath"
	"strconv"
	"testing"

	"github.com/jessevdk/go-flags"
	"github.com/minio/console/api"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// checkListenerPair loads the pair that the HTTPS listener loads, from the
// values that the listener's parser gives: a flag given empty stays empty,
// an environment variable stands in for a flag that is not given, and quotes
// around a path are removed. It loads nothing when the listener is not
// enabled, or when a path is a pipe, a socket or a device, which can be
// read once only.
func TestCheckListenerPair(t *testing.T) {
	tests := []struct {
		name string
		// setup writes into dir and returns the arguments of the parser.
		setup   func(t *testing.T, dir string) []string
		https   bool
		wantErr string
	}{
		{
			name: "--tls-certificate with no PEM data and the key from TLS_PRIVATE_KEY",
			setup: func(t *testing.T, dir string) []string {
				writePair(t, filepath.Join(dir, "tls.crt"), filepath.Join(dir, "tls.key"))
				writeFile(t, filepath.Join(dir, "bad.crt"), "not a certificate\n")
				t.Setenv("TLS_PRIVATE_KEY", filepath.Join(dir, "tls.key"))
				return []string{"--tls-certificate", filepath.Join(dir, "bad.crt")}
			},
			https:   true,
			wantErr: "unable to load TLS certificate '",
		},
		{
			name: "TLS_CERTIFICATE and TLS_PRIVATE_KEY naming files that are not there",
			setup: func(t *testing.T, dir string) []string {
				t.Setenv("TLS_CERTIFICATE", filepath.Join(dir, "missing.crt"))
				t.Setenv("TLS_PRIVATE_KEY", filepath.Join(dir, "missing.key"))
				return nil
			},
			https:   true,
			wantErr: "unable to load TLS certificate '",
		},
		{
			name: "TLS_CERTIFICATE and TLS_PRIVATE_KEY naming a pair that loads",
			setup: func(t *testing.T, dir string) []string {
				writePair(t, filepath.Join(dir, "tls.crt"), filepath.Join(dir, "tls.key"))
				t.Setenv("TLS_CERTIFICATE", filepath.Join(dir, "tls.crt"))
				t.Setenv("TLS_PRIVATE_KEY", filepath.Join(dir, "tls.key"))
				return nil
			},
			https: true,
		},
		{
			name: "--tls-key given empty, and TLS_PRIVATE_KEY naming a file that is not there",
			setup: func(t *testing.T, dir string) []string {
				writePair(t, filepath.Join(dir, "tls.crt"), filepath.Join(dir, "tls.key"))
				t.Setenv("TLS_PRIVATE_KEY", filepath.Join(dir, "missing.key"))
				return []string{"--tls-certificate", filepath.Join(dir, "tls.crt"), "--tls-key="}
			},
			https: true,
		},
		{
			name: "--tls-certificate in double quotes, and the key from TLS_PRIVATE_KEY",
			setup: func(t *testing.T, dir string) []string {
				writePair(t, filepath.Join(dir, "tls.crt"), filepath.Join(dir, "tls.key"))
				t.Setenv("TLS_PRIVATE_KEY", filepath.Join(dir, "tls.key"))
				return []string{"--tls-certificate", strconv.Quote(filepath.Join(dir, "tls.crt"))}
			},
			https: true,
		},
		{
			name: "TLS_CERTIFICATE naming a directory",
			setup: func(t *testing.T, dir string) []string {
				writePair(t, filepath.Join(dir, "tls.crt"), filepath.Join(dir, "tls.key"))
				t.Setenv("TLS_CERTIFICATE", dir)
				t.Setenv("TLS_PRIVATE_KEY", filepath.Join(dir, "tls.key"))
				return nil
			},
			https:   true,
			wantErr: "unable to load TLS certificate '",
		},
		{
			name: "--tls-certificate naming a directory, and the key from TLS_PRIVATE_KEY",
			setup: func(t *testing.T, dir string) []string {
				writePair(t, filepath.Join(dir, "tls.crt"), filepath.Join(dir, "tls.key"))
				t.Setenv("TLS_PRIVATE_KEY", filepath.Join(dir, "tls.key"))
				return []string{"--tls-certificate", dir}
			},
			https:   true,
			wantErr: "unable to load TLS certificate '",
		},
		{
			name: "TLS_CERTIFICATE and TLS_PRIVATE_KEY naming files that are not there, HTTPS not enabled",
			setup: func(t *testing.T, dir string) []string {
				t.Setenv("TLS_CERTIFICATE", filepath.Join(dir, "missing.crt"))
				t.Setenv("TLS_PRIVATE_KEY", filepath.Join(dir, "missing.key"))
				return nil
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			for _, name := range []string{"TLS_CERTIFICATE", "TLS_PRIVATE_KEY"} {
				t.Setenv(name, "")
				require.NoError(t, os.Unsetenv(name))
			}
			args := tt.setup(t, t.TempDir())
			server := &api.Server{}
			_, err := flags.NewParser(server, flags.None).ParseArgs(args)
			require.NoError(t, err)
			if tt.https {
				server.EnabledListeners = []string{"http", "https"}
			}

			err = checkListenerPair(server)
			if tt.wantErr == "" {
				require.NoError(t, err)
				return
			}
			require.Error(t, err)
			assert.Contains(t, err.Error(), tt.wantErr)
		})
	}
}
