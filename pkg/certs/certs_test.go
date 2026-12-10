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

package certs

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A private key file with no PEM data in it is an error, not a panic.
func TestLoadX509KeyPairWithoutPEMKey(t *testing.T) {
	for name, key := range map[string]string{"empty": "", "no PEM block": "not a key\n"} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			certFile, keyFile := filepath.Join(dir, PublicCertFile), filepath.Join(dir, PrivateKeyFile)
			require.NoError(t, os.WriteFile(certFile, []byte("not a certificate\n"), 0o600))
			require.NoError(t, os.WriteFile(keyFile, []byte(key), 0o600))

			_, err := LoadX509KeyPair(certFile, keyFile)
			assert.EqualError(t, err, "the private key contains no PEM data")
		})
	}
}
