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
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"

	"github.com/go-openapi/loads"
	"github.com/jessevdk/go-flags"
	"github.com/minio/cli"
	"github.com/minio/console/api"
	"github.com/minio/console/api/operations"
	"github.com/minio/console/pkg/certs"
)

// starts the server
var serverCmd = cli.Command{
	Name:    "server",
	Aliases: []string{"srv"},
	Usage:   "Start MinIO Console server",
	Action:  StartServer,
	Flags: []cli.Flag{
		cli.StringFlag{
			Name:  "host",
			Value: api.GetHostname(),
			Usage: "bind to a specific HOST, HOST can be an IP or hostname",
		},
		cli.IntFlag{
			Name:  "port",
			Value: api.GetPort(),
			Usage: "bind to specific HTTP port",
		},
		// This is kept here for backward compatibility,
		// hostname's do not have HTTP or HTTPs
		// hostnames are opaque so using --host
		// works for both HTTP and HTTPS setup.
		cli.StringFlag{
			Name:   "tls-host",
			Value:  api.GetHostname(),
			Hidden: true,
		},
		cli.StringFlag{
			Name:  "certs-dir",
			Value: certs.GlobalCertsCADir.Get(),
			Usage: "path to certs directory",
		},
		cli.IntFlag{
			Name:  "tls-port",
			Value: api.GetTLSPort(),
			Usage: "bind to specific HTTPS port",
		},
		cli.StringFlag{
			Name:  "tls-redirect",
			Value: api.GetTLSRedirect(),
			Usage: "toggle HTTP->HTTPS redirect",
		},
		cli.StringFlag{
			Name:   "tls-certificate",
			Value:  "",
			Usage:  "path to TLS public certificate",
			Hidden: true,
		},
		cli.StringFlag{
			Name:   "tls-key",
			Value:  "",
			Usage:  "path to TLS private key",
			Hidden: true,
		},
		cli.StringFlag{
			Name:   "tls-ca",
			Value:  "",
			Usage:  "path to TLS Certificate Authority",
			Hidden: true,
		},
	},
}

func buildServer() (*api.Server, error) {
	swaggerSpec, err := loads.Embedded(api.SwaggerJSON, api.FlatSwaggerJSON)
	if err != nil {
		return nil, err
	}

	consoleAPI := operations.NewConsoleAPI(swaggerSpec)
	consoleAPI.Logger = api.LogInfo
	server := api.NewServer(consoleAPI)

	parser := flags.NewParser(server, flags.Default)
	parser.ShortDescription = "MinIO Console Server"
	parser.LongDescription = swaggerSpec.Spec().Info.Description

	server.ConfigureFlags()

	// register all APIs
	server.ConfigureAPI()

	for _, optsGroup := range consoleAPI.CommandLineOptionsGroups {
		_, err := parser.AddGroup(optsGroup.ShortDescription, optsGroup.LongDescription, optsGroup.Options)
		if err != nil {
			return nil, err
		}
	}

	if _, err := parser.Parse(); err != nil {
		return nil, err
	}

	return server, nil
}

func loadAllCerts(ctx *cli.Context) error {
	var err error
	// Set all certs and CAs directories path
	certs.GlobalCertsDir, _, err = certs.NewConfigDirFromCtx(ctx, "certs-dir", certs.DefaultCertsDir.Get)
	if err != nil {
		// Without a certs directory there is nothing to load: log this as a
		// warning and continue running console without TLS certificates
		api.LogError("Unable to load certs, console runs without TLS certificates: %v", err)
		return nil
	}

	certs.GlobalCertsCADir = &certs.ConfigDir{Path: filepath.Join(certs.GlobalCertsDir.Get(), certs.CertsCADir)}

	// NewConfigDirFromCtx does not report a certs directory that it could not
	// create for lack of permission, nor one that it may not search. Such a
	// directory gives nothing to load, and the rest is loaded all the same.
	// Stat on the CAs path needs only the permission to search the certs
	// directory, so it fails with a permission error exactly when that one is
	// denied.
	certsDirUsable := true
	if _, err = os.Stat(certs.GlobalCertsDir.Get()); err != nil {
		certsDirUsable = false
	} else if _, err = os.Stat(certs.GlobalCertsCADir.Get()); errors.Is(err, os.ErrPermission) {
		certsDirUsable = false
	}
	if !certsDirUsable {
		api.LogError("Unable to use certs directory, console runs without its certificates: %v", err)
	}

	// The CAs directory is created when it can be. When it cannot, the
	// certificates are loaded all the same: a CAs directory that is not there
	// holds nothing to load. The start stops below when the CAs path is there
	// and cannot be read, or is a file with no certificate in it.
	if err = certs.MkdirAllIgnorePerm(certs.GlobalCertsCADir.Get()); err != nil {
		api.LogError("Unable to create certs CA directory at %s: %v", certs.GlobalCertsCADir.Get(), err)
	}

	// GetAllCertificatesAndCAs leaves out, with no error, a CAs path or a file
	// in the CAs directory that it is not allowed to read, and a CAs path that
	// is a symbolic link to nothing.
	if certsDirUsable {
		if err = checkCAsReadable(certs.GlobalCertsCADir.Get()); err != nil {
			return fmt.Errorf("unable to load the CAs at %s: %w", certs.GlobalCertsCADir.Get(), err)
		}
	}

	// load the certificates and the CAs
	api.GlobalRootCAs, api.GlobalPublicCerts, api.GlobalTLSCertsManager, err = certs.GetAllCertificatesAndCAs()
	if err != nil {
		return fmt.Errorf("unable to load certificates at %s: failed with %w", certs.GlobalCertsDir.Get(), err)
	}

	{
		// TLS flags from swagger server, used to support VMware vsphere operator version.
		swaggerServerCertificate := ctx.String("tls-certificate")
		swaggerServerCertificateKey := ctx.String("tls-key")
		swaggerServerCACertificate := ctx.String("tls-ca")
		// load tls cert and key from swagger server tls-certificate and tls-key flags
		if swaggerServerCertificate != "" && swaggerServerCertificateKey != "" {
			// The pair is loaded here as the one that serves it loads it: the
			// manager with certs.LoadX509KeyPair, and, when the certs directory
			// holds no certificate and the manager is nil, the HTTPS listener
			// with tls.LoadX509KeyPair. A pair that fails to load stops the
			// start, and one that is served is accepted. Its certificates are
			// taken from the loaded pair.
			load := certs.LoadX509KeyPair
			if api.GlobalTLSCertsManager == nil {
				load = tls.LoadX509KeyPair
			}
			pair, err := load(swaggerServerCertificate, swaggerServerCertificateKey)
			if err != nil {
				return fmt.Errorf("unable to load TLS certificate '%s,%s': %w", swaggerServerCertificate, swaggerServerCertificateKey, err)
			}
			if err = api.GlobalTLSCertsManager.AddCertificate(swaggerServerCertificate, swaggerServerCertificateKey); err != nil {
				return err
			}
			for _, der := range pair.Certificate {
				x509Cert, err := x509.ParseCertificate(der)
				if err != nil {
					return fmt.Errorf("unable to load TLS certificate '%s': %w", swaggerServerCertificate, err)
				}
				api.GlobalPublicCerts = append(api.GlobalPublicCerts, x509Cert)
			}
		}

		// load ca cert from swagger server tls-ca flag
		if swaggerServerCACertificate != "" {
			caCert, caCertErr := os.ReadFile(swaggerServerCACertificate)
			if caCertErr == nil {
				api.GlobalRootCAs.AppendCertsFromPEM(caCert)
			}
		}
	}

	if api.GlobalTLSCertsManager != nil {
		api.GlobalTLSCertsManager.ReloadOnSignal(syscall.SIGHUP)
	}

	return nil
}

// checkCAsReadable returns an error when path is there and cannot be opened,
// when it is a symbolic link to nothing, or when it is a directory and one of
// its files cannot be read for lack of permission. A path that is not there
// holds nothing to load, and the other errors of its files are left to
// GetAllCertificatesAndCAs, which skips them as before.
func checkCAsReadable(path string) error {
	f, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		if _, lerr := os.Lstat(path); lerr == nil {
			return fmt.Errorf("%s is a symbolic link to a path that is not there", path)
		}
		return nil
	}
	if err != nil {
		return err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.IsDir() {
		return err
	}
	names, err := f.Readdirnames(0)
	if err != nil {
		return err
	}
	for _, name := range names {
		// A directory holds no CA for GetAllCertificatesAndCAs, whatever its
		// permissions.
		name = filepath.Join(path, name)
		if info, err = os.Stat(name); err == nil && info.IsDir() {
			continue
		}
		if _, err = os.ReadFile(name); errors.Is(err, os.ErrPermission) {
			return err
		}
	}
	return nil
}
