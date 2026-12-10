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

package api

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"testing"

	authApi "github.com/minio/console/api/operations/auth"
	"github.com/minio/console/models"
	"github.com/minio/madmin-go/v3"

	iampolicy "github.com/minio/pkg/v3/policy"

	"github.com/minio/minio-go/v7/pkg/credentials"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Define a mock struct of ConsoleCredentialsI interface implementation
type consoleCredentialsMock struct{}

func (ac consoleCredentialsMock) GetActions() []string {
	return []string{}
}

func (ac consoleCredentialsMock) GetAccountAccessKey() string {
	return ""
}

// Common mocks
var consoleCredentialsGetMock func() (credentials.Value, error)

// mock function of Get()
func (ac consoleCredentialsMock) Get() (credentials.Value, error) {
	return consoleCredentialsGetMock()
}

func TestLogin(t *testing.T) {
	funcAssert := assert.New(t)
	consoleCredentials := consoleCredentialsMock{}
	// Test Case 1: Valid consoleCredentials
	consoleCredentialsGetMock = func() (credentials.Value, error) {
		return credentials.Value{
			AccessKeyID:     "fakeAccessKeyID",
			SecretAccessKey: "fakeSecretAccessKey",
			SessionToken:    "fakeSessionToken",
			SignerType:      0,
		}, nil
	}
	token, err := login(consoleCredentials, nil)
	funcAssert.NotEmpty(token, "Token was returned empty")
	funcAssert.Nil(err, "error creating a session")

	// Test Case 2: Invalid credentials
	consoleCredentialsGetMock = func() (credentials.Value, error) {
		return credentials.Value{}, errors.New("")
	}
	_, err = login(consoleCredentials, nil)
	funcAssert.NotNil(err, "not error returned creating a session")
}

func Test_getAccountInfo(t *testing.T) {
	type args struct {
		ctx context.Context
	}
	tests := []struct {
		name     string
		args     args
		want     *iampolicy.Policy
		wantErr  bool
		mockFunc func(client *AdminClientMock)
	}{
		{
			name: "error getting account info",
			args: args{
				ctx: context.Background(),
			},
			want:    nil,
			wantErr: true,
			mockFunc: func(client *AdminClientMock) {
				client.minioAccountInfoMock = func(_ context.Context) (madmin.AccountInfo, error) {
					return madmin.AccountInfo{}, errors.New("something went wrong")
				}
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(_ *testing.T) {
			client := AdminClientMock{}
			if tt.mockFunc != nil {
				tt.mockFunc(&client)
			}
			got, err := getAccountInfo(tt.args.ctx, client)
			if (err != nil) != tt.wantErr {
				t.Errorf("getAccountInfo() error = %v, wantErr %v", err, tt.wantErr)
				return
			}
			if tt.want != nil {
				if !reflect.DeepEqual(got, tt.want) {
					t.Errorf("getAccountInfo() got = %v, want %v", got, tt.want)
				}
			}
		})
	}
}

// loginTo sends a login with an access key and a secret key to the MinIO
// server at minioURL, through GlobalTransport as it is configured now.
func loginTo(t *testing.T, minioURL string) *CodedAPIError {
	t.Helper()
	t.Setenv(ConsoleMinIOServer, minioURL)
	req, err := http.NewRequest(http.MethodPost, "/api/v1/login", nil)
	require.NoError(t, err)
	response, apiErr := getLoginResponse(authApi.LoginParams{
		HTTPRequest: req,
		Body:        &models.LoginRequest{AccessKey: "accessKey", SecretKey: "secretKey"},
	})
	require.Nil(t, response)
	require.NotNil(t, apiErr)
	return apiErr
}

// A login that fails because the console refuses the TLS certificate of the
// MinIO server answers 503 with ErrLoginTLSCertificate, and not 401 with
// "invalid login". The tests of api/tls_test.go check that GlobalTransport
// refuses these certificates; this one checks what the login answers.
func TestGetLoginResponseCertificateRefused(t *testing.T) {
	servers := map[string]func(t *testing.T) (*httptest.Server, *x509.CertPool){
		"no trusted CA signed it": func(t *testing.T) (*httptest.Server, *x509.CertPool) {
			return newTLSServer(t), poolOf()
		},
		"it does not name the host": func(t *testing.T) (*httptest.Server, *x509.CertPool) {
			srv := newTLSServerNaming(t, "minio.invalid")
			return srv, poolOf(srv.Certificate())
		},
		"it has expired": func(t *testing.T) (*httptest.Server, *x509.CertPool) {
			srv := newTLSServerExpired(t)
			return srv, poolOf(srv.Certificate())
		},
	}
	for name, server := range servers {
		t.Run(name, func(t *testing.T) {
			srv, rootCAs := server(t)
			require.NoError(t, configureGlobalTransportTLS(t, notSet, rootCAs))

			apiErr := loginTo(t, srv.URL)
			assert.Equal(t, 503, apiErr.Code)
			assert.Equal(t, ErrLoginTLSCertificate.Error(), apiErr.APIError.Message)
			assert.Empty(t, apiErr.APIError.DetailedMessage)
		})
	}
}

// A login that fails for a reason other than the TLS certificate still
// answers "invalid login": here the console accepts the certificate, and the
// server answers with no credentials.
func TestGetLoginResponseCertificateAccepted(t *testing.T) {
	trusted := newTLSServer(t)
	for name, setup := range map[string]struct {
		value   string
		rootCAs *x509.CertPool
	}{
		"verification on, the CA trusted": {notSet, poolOf(trusted.Certificate())},
		"verification off":                {"off", poolOf()},
	} {
		t.Run(name, func(t *testing.T) {
			require.NoError(t, configureGlobalTransportTLS(t, setup.value, setup.rootCAs))

			apiErr := loginTo(t, trusted.URL)
			assert.Equal(t, 401, apiErr.Code)
			assert.Equal(t, ErrInvalidLogin.Error(), apiErr.APIError.Message)
		})
	}
}

// Go reports a refused certificate of an HTTPS proxy as a "proxyconnect"
// error. That is not the certificate of the MinIO server, so the login keeps
// the answer it had for it.
func TestIsTLSCertificateErrorProxy(t *testing.T) {
	refused := &tls.CertificateVerificationError{Err: x509.UnknownAuthorityError{}}
	server := &url.Error{Op: "Post", URL: "https://minio:9000/", Err: refused}
	proxy := &url.Error{Op: "Post", URL: "https://minio:9000/", Err: &net.OpError{Op: "proxyconnect", Net: "tcp", Err: refused}}
	assert.True(t, isTLSCertificateError(server))
	assert.False(t, isTLSCertificateError(proxy))
	assert.False(t, isTLSCertificateError(errors.New("x509: certificate signed by unknown authority")))
}

// The text of a certificate error names the certificate, and other checks of
// ErrorWithContext look for words in the text. Whatever the text says, the
// answer to a refused certificate is 503 with ErrLoginTLSCertificate.
func TestErrorWithContextLoginTLSCertificate(t *testing.T) {
	for _, reason := range []string{
		"x509: certificate signed by unknown authority",
		`x509: certificate signed by unknown authority (possibly because of "crypto/rsa: verification error" while trying to verify candidate authority certificate "login not allowed")`,
		`x509: certificate signed by unknown authority (possibly because of "crypto/rsa: verification error" while trying to verify candidate authority certificate "Access Denied")`,
		"x509: certificate is valid for invalid login, not minio",
	} {
		apiErr := ErrorWithContext(context.Background(), fmt.Errorf("%w: %w", ErrLoginTLSCertificate, errors.New(reason)))
		assert.Equal(t, 503, apiErr.Code, reason)
		assert.Equal(t, ErrLoginTLSCertificate.Error(), apiErr.APIError.Message, reason)
		assert.Empty(t, apiErr.APIError.DetailedMessage, reason)
	}
}
