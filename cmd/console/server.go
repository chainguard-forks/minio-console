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
	"bytes"
	"crypto"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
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
	// Lstat on the CAs path needs only the permission to search the certs
	// directory, and does not follow a symbolic link, so it fails with a
	// permission error exactly when that one is denied.
	certsDirUsable := true
	if _, err = os.Stat(certs.GlobalCertsDir.Get()); err != nil {
		certsDirUsable = false
	} else if _, err = os.Lstat(certs.GlobalCertsCADir.Get()); errors.Is(err, os.ErrPermission) {
		certsDirUsable = false
	}
	if !certsDirUsable {
		api.LogError("Unable to use certs directory, console loads nothing from it: %v", err)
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
		// GetAllCertificatesAndCAs also leaves out, with no error, a pair
		// whose file it cannot reach.
		if err = checkPairsReachable(certs.GlobalCertsDir.Get()); err != nil {
			return fmt.Errorf("unable to load certificates at %s: %w", certs.GlobalCertsDir.Get(), err)
		}
	}

	// load the certificates and the CAs
	api.GlobalRootCAs, api.GlobalPublicCerts, api.GlobalTLSCertsManager, err = certs.GetAllCertificatesAndCAs()
	if err != nil {
		return fmt.Errorf("unable to load certificates at %s: failed with %w", certs.GlobalCertsDir.Get(), err)
	}

	{
		// TLS flags from swagger server, used to support VMware vsphere operator version.
		// The listener's parser, go-flags, removes the double quotes
		// around a path; the pair is read here as it reads it.
		rawCertificate, rawCertificateKey := ctx.String("tls-certificate"), ctx.String("tls-key")
		swaggerServerCertificate := unquoteFlag(rawCertificate)
		swaggerServerCertificateKey := unquoteFlag(rawCertificateKey)
		swaggerServerCACertificate := ctx.String("tls-ca")
		// load tls cert and key from swagger server tls-certificate and tls-key flags
		// The values as given decide, as on the base: a value of two double
		// quotes alone is empty without them, and was not on the base.
		if rawCertificate != "" && rawCertificateKey != "" {
			// The HTTPS listener loads the pair with tls.LoadX509KeyPair, and
			// the manager, when there is one, with certs.LoadX509KeyPair in
			// AddCertificate. The pair is loaded here as the listener loads
			// it, so that one that fails to load stops the start also when
			// the manager is nil and AddCertificate loads nothing.
			if swaggerServerCertificate != "" && swaggerServerCertificateKey != "" {
				if err = loadListenerPair(swaggerServerCertificate, swaggerServerCertificateKey); err != nil {
					return err
				}
			}
			// The manager and the public certificates get the values as they
			// were given, quotes and all, as on the base. A quoted value
			// usually names no file there: the base returned the manager's
			// error, which StartServer logged before it went on without
			// loading the rest (--tls-ca and the reload on SIGHUP), and the
			// listener, whose parser removes the quotes, loads the pair
			// checked above. Where the manager is nil, AddCertificate loads
			// nothing, and the file named as given is read below.
			quoted := rawCertificate != swaggerServerCertificate || rawCertificateKey != swaggerServerCertificateKey
			if err = api.GlobalTLSCertsManager.AddCertificate(rawCertificate, rawCertificateKey); err != nil {
				if !quoted {
					return err
				}
				api.LogError("Unable to load certs: %v", err)
				return nil
			}
			if err = loadFlagPublicCerts(rawCertificate); err != nil {
				return err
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

// checkPairsReachable returns an error when public.crt and private.key are
// both in dir and one of them cannot be reached, a symbolic link to nothing
// or into a directory that may not be searched, or is not a file. It
// checks the domain directories too when dir holds a pair of its own, since
// GetAllCertificatesAndCAs reads them only then. A domain directory that is
// a symbolic link it cannot follow, or that it may not search, is skipped,
// as GetAllCertificatesAndCAs skips it: what it holds cannot be known.
func checkPairsReachable(dir string) error {
	if err := checkPairReachable(dir); err != nil {
		return err
	}
	for _, name := range []string{certs.PublicCertFile, certs.PrivateKeyFile} {
		if info, err := os.Stat(filepath.Join(dir, name)); err != nil || !info.Mode().IsRegular() {
			return nil
		}
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		if entry.Name() == certs.CertsCADir || strings.HasPrefix(entry.Name(), "..") {
			continue
		}
		sub := filepath.Join(dir, entry.Name())
		if info, err := os.Stat(sub); err != nil || !info.IsDir() {
			continue
		}
		if err = checkPairReachable(sub); err != nil {
			return err
		}
	}
	return nil
}

// checkPairReachable returns an error when public.crt and private.key are
// both in dir and os.Stat cannot reach one of them, or reaches something
// other than a file. A name alone is no pair, and is left out as before.
func checkPairReachable(dir string) error {
	names := []string{filepath.Join(dir, certs.PublicCertFile), filepath.Join(dir, certs.PrivateKeyFile)}
	for _, name := range names {
		if _, err := os.Lstat(name); err != nil {
			return nil
		}
	}
	for _, name := range names {
		info, err := os.Stat(name)
		if err != nil {
			return fmt.Errorf("%s cannot be reached: %w", name, err)
		}
		if !info.Mode().IsRegular() {
			return fmt.Errorf("%s is not a file", name)
		}
	}
	return nil
}

// checkCAsReadable returns an error when path is there and cannot be opened,
// when it is a symbolic link to nothing, when it is neither a file nor a
// directory, or when it is a directory and one of its files cannot be
// reached or opened for lack of permission. A path that is not there holds
// nothing to load. The other entries of the directory, and the other errors
// of its files, are left to GetAllCertificatesAndCAs, which skips them, or
// waits on them, as before.
func checkCAsReadable(path string) error {
	info, err := os.Stat(path)
	if errors.Is(err, os.ErrNotExist) {
		if _, lerr := os.Lstat(path); lerr == nil {
			return fmt.Errorf("%s is a symbolic link to a path that is not there", path)
		}
		return nil
	}
	if err != nil {
		return err
	}
	if !info.IsDir() && !info.Mode().IsRegular() {
		return fmt.Errorf("%s is neither a file nor a directory", path)
	}
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	if !info.IsDir() {
		return nil
	}
	names, err := f.Readdirnames(0)
	if err != nil {
		return err
	}
	for _, name := range names {
		name = filepath.Join(path, name)
		info, err = os.Stat(name)
		if errors.Is(err, os.ErrPermission) {
			return err
		}
		if err != nil || !info.Mode().IsRegular() {
			continue
		}
		file, err := os.Open(name)
		if errors.Is(err, os.ErrPermission) {
			return err
		}
		if err == nil {
			file.Close()
		}
	}
	return nil
}

// checkListenerPair loads the pair that the HTTPS listener of server loads
// (Server.Serve in api/custom-server.go), from the values that its parser,
// go-flags, gave --tls-certificate and --tls-key, or TLS_CERTIFICATE and
// TLS_PRIVATE_KEY in their place. It loads nothing when the listener is not
// enabled, or when either value is empty, as the listener does.
func checkListenerPair(server *api.Server) error {
	schemes := server.EnabledListeners
	if len(schemes) == 0 {
		schemes = []string{"http"}
	}
	if !slices.Contains(schemes, "https") {
		return nil
	}
	cert, key := string(server.TLSCertificate), string(server.TLSCertificateKey)
	if cert == "" || key == "" {
		return nil
	}
	return loadListenerPair(cert, key)
}

// loadListenerPair loads cert and key as the HTTPS listener does, with
// tls.LoadX509KeyPair. One that can be read once only, such as a pipe, is
// not read here: it is read where the base read it. The other is then read
// alone and parsed, and when both can be read once, neither is read here.
func loadListenerPair(cert, key string) error {
	certOnce, keyOnce := readOnce(cert), readOnce(key)
	var err error
	switch {
	case !certOnce && !keyOnce:
		_, err = tls.LoadX509KeyPair(cert, key)
	case !certOnce:
		err = checkCertificateFile(cert)
	case !keyOnce:
		err = checkKeyFile(key)
	}
	if err != nil {
		return fmt.Errorf("unable to load TLS certificate '%s,%s': %w", cert, key, err)
	}
	return nil
}

// checkCertificateFile reads name and parses its first CERTIFICATE block,
// as tls.X509KeyPair parses the leaf.
func checkCertificateFile(name string) error {
	block, err := firstPEMBlock(name, func(t string) bool { return t == "CERTIFICATE" }, "certificate")
	if err != nil {
		return err
	}
	_, err = x509.ParseCertificate(block.Bytes)
	return err
}

// loadFlagPublicCerts adds the certificates of the --tls-certificate file
// to the console's public certificates, as certs.ParsePublicCertFile parses
// them, and reads the file once, where the base read it. A file it cannot
// read or parse is left out as on the base, except when the certs
// directory gave no certificate. Then the start stops at a name it cannot
// read, unless the name is not there or cannot be there (too long, under
// a file that is not a directory, in a loop of symbolic links, or on
// Windows a name that no file may have): a
// symbolic link to a path that is not there stops it, and so does a name
// in a directory it may not search. It stops too at a file that holds no
// certificate, under any PEM label, such as a pipe whose writer sent
// nothing or a file that holds a public key alone, and at a certificate
// block, labeled "CERTIFICATE" or "X509 CERTIFICATE", that
// cannot be decoded or parsed, intermediates too. Without that the console
// could be left on HTTP alone without a word, since the HTTPS listener is
// not started without a certificate, or could serve a chain that lacks the
// block, since the PEM decoder skips a block that it cannot decode when
// another follows. Text after the blocks, and blocks of other types beside
// a certificate, do not stop it; text after the blocks leaves it on HTTP as on the base. A
// name given in quotes is read with its quotes, as on the base, and
// usually names no file.
func loadFlagPublicCerts(name string) error {
	first := len(api.GlobalPublicCerts) == 0
	data, err := os.ReadFile(name)
	if err != nil {
		// A name that is not there, or that cannot be there, is left out as
		// on the base: a name too long to be there, one whose path runs
		// through a file that is not a directory, one whose path loops
		// through symbolic links, and on Windows one that no file may have,
		// such as a name with a double quote in it. Any other name stops the start: one that
		// is there, a symbolic link to a path that is not there among them,
		// and one that cannot be looked up for another reason, such as a
		// name in a directory that may not be searched.
		_, statErr := os.Lstat(name)
		absent := errors.Is(statErr, fs.ErrNotExist) || errors.Is(statErr, syscall.ENAMETOOLONG) ||
			errors.Is(statErr, syscall.ENOTDIR) || errors.Is(statErr, syscall.ELOOP) || nameCannotBe(statErr)
		if first && !absent {
			return fmt.Errorf("unable to load TLS certificate '%s': %w", name, err)
		}
		return nil
	}
	x509Certs, parseErr := parsePublicCerts(data, name)
	if first {
		// parsePublicCerts trims the space before the first block, and the
		// listener does not: the check reads the file both ways, so that a
		// block either of them reads is checked.
		var n, trimmed int
		if n, err = checkCertificateBlocks(data); err == nil {
			trimmed, err = checkCertificateBlocks(bytes.TrimSpace(data))
		}
		// parsePublicCerts takes a certificate under any PEM label: the file
		// holds no certificate when neither reading finds a block, of any
		// type, that parses as one. A certificate of another type with text
		// after it leaves it on HTTP as on the base.
		if err == nil && n == 0 && trimmed == 0 && !holdsCertificate(data) && !holdsCertificate(bytes.TrimSpace(data)) {
			err = errors.New("it holds no certificate")
		}
		if err != nil {
			return fmt.Errorf("unable to load TLS certificate '%s': %w", name, err)
		}
	}
	if parseErr == nil {
		api.GlobalPublicCerts = append(api.GlobalPublicCerts, x509Certs...)
	}
	return nil
}

// holdsCertificate reports whether a PEM block of data, under any label,
// parses as an X.509 certificate.
func holdsCertificate(data []byte) bool {
	for {
		var block *pem.Block
		if block, data = pem.Decode(data); block == nil {
			return false
		}
		if _, err := x509.ParseCertificate(block.Bytes); err == nil {
			return true
		}
	}
}

// parsePublicCerts parses data as certs.ParsePublicCertFile parses the
// contents of the file name.
func parsePublicCerts(data []byte, name string) ([]*x509.Certificate, error) {
	var x509Certs []*x509.Certificate
	current := bytes.TrimSpace(data)
	for len(current) > 0 {
		var block *pem.Block
		if block, current = pem.Decode(current); block == nil {
			return nil, fmt.Errorf("could not read PEM block from file %s", name)
		}
		x509Cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, err
		}
		x509Certs = append(x509Certs, x509Cert)
	}
	if len(x509Certs) == 0 {
		return nil, fmt.Errorf("empty public certificate file %s", name)
	}
	return x509Certs, nil
}

// checkCertificateBlocks decodes and parses each certificate block of
// data, intermediates too, and returns an error for one that cannot be
// decoded or parsed. A certificate block is labeled "CERTIFICATE", or
// "X509 CERTIFICATE", the older label that the parse of the public
// certificates takes too. A block starts, as encoding/pem reads it, at a
// line that is "-----BEGIN <label>-----" and ends at the next line that
// starts with "-----END ", with no other "-----BEGIN " line before it.
// Blocks of other types, and text around the blocks, are skipped, even
// text that names a PEM marker inside a line. It returns the number of
// certificate blocks it checked.
func checkCertificateBlocks(data []byte) (int, error) {
	n := 0
	const end = "\n-----END "
	for len(data) > 0 {
		line, rest, _ := bytes.Cut(data, []byte("\n"))
		label := ""
		switch string(bytes.TrimRight(line, " \t\r")) {
		case "-----BEGIN CERTIFICATE-----":
			label = "CERTIFICATE"
		case "-----BEGIN X509 CERTIFICATE-----":
			label = "X509 CERTIFICATE"
		}
		if label == "" {
			data = rest
			continue
		}
		blockEnd := len(data)
		if i := bytes.Index(data, []byte(end)); i >= 0 {
			blockEnd = i + 1
			if j := bytes.IndexByte(data[blockEnd:], '\n'); j >= 0 {
				blockEnd += j + 1
			} else {
				blockEnd = len(data)
			}
		}
		// A block with no end line of its own runs into the next one, which
		// encoding/pem would then read in its place.
		if bytes.Contains(data[len(line):blockEnd], []byte("\n-----BEGIN ")) {
			return n, errors.New("it holds a certificate block that cannot be decoded")
		}
		block, _ := pem.Decode(data[:blockEnd])
		if block == nil || block.Type != label {
			return n, errors.New("it holds a certificate block that cannot be decoded")
		}
		if _, err := x509.ParseCertificate(block.Bytes); err != nil {
			return n, err
		}
		n++
		data = data[blockEnd:]
	}
	return n, nil
}

// checkKeyFile reads name and parses its first private key block in the
// forms that tls.X509KeyPair accepts: PKCS #1, PKCS #8 and SEC 1, and in
// PKCS #8 only the keys that sign, which are the ones it accepts.
func checkKeyFile(name string) error {
	block, err := firstPEMBlock(name, func(t string) bool {
		return t == "PRIVATE KEY" || strings.HasSuffix(t, " PRIVATE KEY")
	}, "private key")
	if err != nil {
		return err
	}
	if _, err = x509.ParsePKCS1PrivateKey(block.Bytes); err == nil {
		return nil
	}
	if key, err := x509.ParsePKCS8PrivateKey(block.Bytes); err == nil {
		// tls.X509KeyPair takes the PKCS #8 keys that sign: RSA, ECDSA and
		// Ed25519, and ML-DSA with Go 1.27. An X25519 key does not sign.
		if _, ok := key.(crypto.Signer); ok {
			return nil
		}
		return fmt.Errorf("%s holds a private key of a type TLS does not use", name)
	}
	if _, err = x509.ParseECPrivateKey(block.Bytes); err == nil {
		return nil
	}
	return fmt.Errorf("%s holds no private key that can be parsed", name)
}

// firstPEMBlock reads name and returns its first PEM block whose type kind
// accepts, picked as tls.X509KeyPair picks it.
func firstPEMBlock(name string, kind func(string) bool, what string) (*pem.Block, error) {
	data, err := os.ReadFile(name)
	if err != nil {
		return nil, err
	}
	for {
		var block *pem.Block
		block, data = pem.Decode(data)
		if block == nil {
			return nil, fmt.Errorf("%s holds no %s PEM block", name, what)
		}
		if kind(block.Type) {
			return block, nil
		}
	}
}

// readOnce reports whether one of names is there and is a named pipe, a
// socket or a character device: what a load at startup could empty
// before the listener reads it. A directory or a missing path is not one,
// and its load fails as the listener's would.
func readOnce(names ...string) bool {
	for _, name := range names {
		info, err := os.Stat(name)
		if err == nil && info.Mode()&(os.ModeNamedPipe|os.ModeSocket|os.ModeCharDevice) != 0 {
			return true
		}
	}
	return false
}

// unquoteFlag removes the double quotes around a flag's value as go-flags
// does (unquoteIfPossible in its convert.go). A value it cannot unquote is
// returned as it is: go-flags refuses it, and the start stops there.
func unquoteFlag(value string) string {
	if !strings.HasPrefix(value, `"`) {
		return value
	}
	if unquoted, err := strconv.Unquote(value); err == nil {
		return unquoted
	}
	return value
}
