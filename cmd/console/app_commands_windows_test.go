// This file is part of MinIO Console Server
// Copyright (c) 2021 MinIO, Inc.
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
	"path/filepath"
	"strconv"
	"testing"

	"github.com/minio/console/api"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// On Windows no file may have a name with a double quote in it, so the
// literal name of a quoted certificate cannot be there, and is left out as
// on the base: the pair loads without the quotes, the list of certificates
// that turns HTTPS on stays empty, and the start goes on, on HTTP alone.
// The test guards against a stop where the base went on, so it passes on
// the base too.
func TestQuotedCertificateGoesOnOnWindows(t *testing.T) {
	keepCertGlobals(t)
	dir := t.TempDir()
	t.Chdir(dir)
	writePair(t, "tls.crt", "tls.key")

	require.NoError(t, loadAllCerts(serverContext(t, map[string]string{
		"certs-dir":       filepath.Join(dir, "certs"),
		"tls-certificate": strconv.Quote("tls.crt"),
		"tls-key":         "tls.key",
	})))
	assert.Empty(t, api.GlobalPublicCerts)
}
