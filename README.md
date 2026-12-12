# MinIO Console

![build](https://github.com/minio/object-browser/actions/workflows/jobs.yaml/badge.svg) ![license](https://img.shields.io/badge/license-AGPL%20V3-blue)

A graphical user interface for [MinIO](https://github.com/minio/minio)

| Object Browser                       | Creating a bucket                     | Object Details                  |
|--------------------------------------|-------------------------------|---------------------------------|
| ![Object Browser](images/pic1-a.png) | ![Dashboard](images/pic2-a.png) | ![Dashboard](images/pic3-a.png) |
| ![Object Browser](images/pic1-b.png) | ![Dashboard](images/pic2-b.png) | ![Dashboard](images/pic3-b.png) |

<!-- markdown-toc start - Don't edit this section. Run M-x markdown-toc-refresh-toc -->
**Table of Contents**

- [MinIO Console](#minio-console)
  - [Install](#install)
    - [Build from source](#build-from-source)
  - [Setup](#setup)
    - [1. Create a user `console` using `mc`](#1-create-a-user-console-using-mc)
    - [2. Create a policy for `console` with admin access to all resources (for testing)](#2-create-a-policy-for-console-with-admin-access-to-all-resources-for-testing)
    - [3. Set the policy for the new `console` user](#3-set-the-policy-for-the-new-console-user)
  - [Start Console service:](#start-console-service)
  - [Start Console service with TLS:](#start-console-service-with-tls)
  - [Connect Console to a Minio using TLS and a self-signed certificate](#connect-console-to-a-minio-using-tls-and-a-self-signed-certificate)
- [Contribute to console Project](#contribute-to-console-project)

<!-- markdown-toc end -->

MinIO Console is a library that provides a management and browser UI overlay for the MinIO Server.

## Setup

All `console` needs is a MinIO user with admin privileges and URL pointing to your MinIO deployment.

> [!NOTE]
> We don't recommend using MinIO's Operator Credentials

### 1. Create a user `console` using `mc`

```bash
mc admin user add myminio/
Enter Access Key: console
Enter Secret Key: xxxxxxxx
```

### 2. Create a policy for `console` with admin access to all resources (for testing)

```sh
cat > admin.json << EOF
{
	"Version": "2012-10-17",
	"Statement": [{
			"Action": [
				"admin:*"
			],
			"Effect": "Allow",
			"Sid": ""
		},
		{
			"Action": [
                "s3:*"
			],
			"Effect": "Allow",
			"Resource": [
				"arn:aws:s3:::*"
			],
			"Sid": ""
		}
	]
}
EOF
```

```sh
mc admin policy create myminio/ consoleAdmin admin.json
```

### 3. Set the policy for the new `console` user

```sh
mc admin policy attach myminio consoleAdmin --user=console
```

> [!NOTE]
> Additionally, you can create policies to limit the privileges for other `console` users, for example, if you
> want the user to only have access to dashboard, buckets, notifications and watch page, the policy should look like
> this:
> ```json
> {
>   "Version": "2012-10-17",
>   "Statement": [
>     {
>       "Action": [
> 	"admin:ServerInfo"
>       ],
>       "Effect": "Allow",
>       "Sid": ""
>     },
>     {
>       "Action": [
> 	"s3:ListenBucketNotification",
> 	"s3:PutBucketNotification",
> 	"s3:GetBucketNotification",
> 	"s3:ListMultipartUploadParts",
> 	"s3:ListBucketMultipartUploads",
> 	"s3:ListBucket",
> 	"s3:HeadBucket",
> 	"s3:GetObject",
> 	"s3:GetBucketLocation",
> 	"s3:AbortMultipartUpload",
> 	"s3:CreateBucket",
> 	"s3:PutObject",
> 	"s3:DeleteObject",
> 	"s3:DeleteBucket",
> 	"s3:PutBucketPolicy",
> 	"s3:DeleteBucketPolicy",
> 	"s3:GetBucketPolicy"
>       ],
>       "Effect": "Allow",
>       "Resource": [
> 	"arn:aws:s3:::*"
>       ],
>       "Sid": ""
>     }
>   ]
> }
> ```

## Start Console service:

Before running console service, following environment settings must be supplied

```sh
# Salt to encrypt JWT payload
export CONSOLE_PBKDF_PASSPHRASE=SECRET

# Required to encrypt JWT payload
export CONSOLE_PBKDF_SALT=SECRET

# MinIO Endpoint
export CONSOLE_MINIO_SERVER=http://localhost:9000
```

Now start the console service.

```
./console server
2021-01-19 02:36:08.893735 I | 2021/01/19 02:36:08 server.go:129: Serving console at http://localhost:9090
```

By default `console` runs on port `9090` this can be changed with `--port` of your choice.

## Start Console service with TLS:

Copy your `public.crt` and `private.key` to `~/.console/certs`, then:

```sh
./console server
2021-01-19 02:36:08.893735 I | 2021/01/19 02:36:08 server.go:129: Serving console at http://[::]:9090
2021-01-19 02:36:08.893735 I | 2021/01/19 02:36:08 server.go:129: Serving console at https://[::]:9443
```

For advanced users, `console` has support for multiple certificates to service clients through multiple domains.

Following tree structure is expected for supporting multiple domains:

```sh
 certs/
  │
  ├─ public.crt
  ├─ private.key
  │
  ├─ example.com/
  │   │
  │   ├─ public.crt
  │   └─ private.key
  └─ foobar.org/
     │
     ├─ public.crt
     └─ private.key
  ...

```

## Connect Console to a Minio using TLS and a self-signed certificate

By default, `console server` verifies the TLS certificate of MinIO, the one of an enabled log or audit webhook
(`CONSOLE_LOGGER_WEBHOOK_ENDPOINT`, `CONSOLE_AUDIT_WEBHOOK_ENDPOINT`), and the one of the OpenID provider when it
ends a session there. `CONSOLE_OUTBOUND_TLS_VERIFY` turns that verification off (see "Turn verification off"
below). Copy under `~/.console/certs/CAs` the
certificate of the certificate authority that signed the certificate of MinIO. When the certificate of MinIO is
self-signed, copy that certificate itself.

```sh
export CONSOLE_MINIO_SERVER=https://localhost:9000
./console server
```

You can verify that the apis work by doing the request on `localhost:9090/api/v1/...`

While verification is on, `console server` refuses the certificate of MinIO, and the one of an enabled log or audit
webhook, unless all of this holds:

 - `console server` trusts the certificate itself, or a certificate that it trusts has signed it, directly or
   through intermediate certificates;
 - it names the host of the URL that `console server` calls, here `localhost`;
 - it has not expired.

`console server` trusts the certificates of the certificate authorities of the system, and the certificates that it
finds in these places when it starts:

 - the files of the `CAs` directory: `~/.console/certs/CAs`, or `<dir>/CAs` with `--certs-dir <dir>`;
 - the files of `/var/run/secrets/kubernetes.io/serviceaccount`, except on Windows;
 - its own certificate: `public.crt` in `~/.console/certs` or in `<dir>`, when `private.key` is there too;
 - the file given with `--tls-ca`.

`console server` does not start, and logs `Unable to load certs`, when one of these fails to load:

 - `public.crt` and `private.key`, when both are in the certs directory, also when one of them is a symbolic link
   that cannot be followed or is not a file;
 - `public.crt` and `private.key` in one of its domain directories, such as `<dir>/example.com`, in the same way, when
   the certs directory has a pair of its own: without one, it does not read the domain directories;
 - the certificate and key given with `--tls-certificate` and `--tls-key`, and, when it has a certificate of its own,
   the ones that `TLS_CERTIFICATE` and `TLS_PRIVATE_KEY` give in place of a flag that is not given at all. When the
   certs directory gives it no certificate, the `--tls-certificate` file must be readable, unless its name is not
   there or cannot be there (it is too long, its path runs through a file that is not a directory or loops through
   symbolic links, or, on Windows, no file may have it, as with a name in double quotes), and must hold a
   certificate, under any PEM label, also when it is a pipe whose writer sends nothing (a public key alone is no
   certificate), and each certificate block in it (labeled `CERTIFICATE`, or `X509 CERTIFICATE` as older files have
   it), intermediates too, must decode and parse; text after the blocks and blocks of another type beside a
   certificate do not stop it, and text after the blocks leaves the console on HTTP alone, as before. A value given
   in double quotes is loaded without them, as the HTTPS listener loads it, when something is left. As before,
   though, the certificates manager and the list of certificates that turns HTTPS on read the value with its quotes,
   which usually names no file. Where a file has that name, its blocks are checked as above; otherwise a certificate
   given so adds none to that list, so that without one from the certs directory the console stays on HTTP alone; and
   when both flags are given beside a pair in the certs directory, the manager's error is logged with
   `Unable to load certs`, and the console goes on without loading `--tls-ca`. A certificate or key that is a named
   pipe, a socket or a character device can be read once only, and the console reads it only where earlier versions
   did. One that fails to load may then be found only when the HTTPS listener starts, after the HTTP listener has
   started, and the console stops there and logs `error serving API`. When only one of the two is such a path, the
   other must be readable and hold a certificate or a private key in PEM form that can be parsed;
 - the `CAs` path, when it is there and cannot be read, is a file with no certificate in it, is neither a file nor a
   directory, or is a symbolic link to a path that is not there, and a file in the `CAs` directory that it is not
   allowed to read.

When it cannot create the certs directory for lack of permission, or may not search it, it logs
`Unable to use certs directory` and loads the rest, `--tls-certificate`, `--tls-key` and `--tls-ca` among it. When it
cannot resolve the certs directory or create it for another reason, for example because a part of its path is a file
or the file system is read-only, or when `--certs-dir` is empty, it logs
`Unable to load certs, console runs without TLS certificates`, starts without a certificate of its own, leaves out
`--tls-certificate`, `--tls-key` and `--tls-ca`, and trusts only the certificates of the system. When it cannot
create the `CAs` directory, it logs `Unable to create certs CA directory` unless a missing permission was the
reason, and goes on as above: it loads the rest when the `CAs` path is not there or holds certificates.

On Linux, `console server` reads the certificates of the system once, from the places that Go reads them from.
`SSL_CERT_FILE` names a file that is read instead of the system's file, and `SSL_CERT_DIR` a list of
directories, separated by `:`, that are read instead of the system's directories. A directory that is to be added to
those of the system is therefore given together with them, for example
`SSL_CERT_DIR=/etc/ssl/certs:/etc/ssl/extra-ca`.

When verification is on and the certificate of MinIO fails the verification, for example because none of these
certificates has signed it, because it does not name the host or because it has expired, `console server` answers a login with an access key and a secret key
with HTTP status 503 and the message `unable to login: MinIO TLS certificate not accepted, see
CONSOLE_OUTBOUND_TLS_VERIFY`, which the login page shows. It logs that message with the reason, for example
`x509: certificate signed by unknown authority`, and the advice to give the console the CA certificate that signed the
certificate of MinIO. A certificate
that Go's TLS client refuses before it verifies it, for example one whose key is larger than the sizes it accepts, and a
refused certificate of an HTTPS proxy do not get this message: the login answers them as it did before. When it refuses
the certificate of an enabled log or audit webhook, it does not start.

### Turn verification off

With `CONSOLE_OUTBOUND_TLS_VERIFY` set to `off`, `console server` does not verify the TLS certificate of MinIO, nor
the one of a log or audit webhook or of the OpenID provider. It does not check who signed the certificate, which host
it names, or whether it has expired, and a certificate under `~/.console/certs/CAs` then changes nothing in these
calls. Go's TLS client still refuses a certificate that it cannot use at all, for example one whose key is larger
than the sizes it accepts.

```sh
export CONSOLE_OUTBOUND_TLS_VERIFY=off
export CONSOLE_MINIO_SERVER=https://localhost:9000
./console server
```

The value of the variable is `on` or `off`. The case of its letters does not matter, and white space around it is
ignored. A variable that is not set, is empty or holds only white space means `on`. `console server` does not start
with any other value.

## Debug logging

In some cases it may be convenient to log all HTTP requests. This can be enabled by setting
the `CONSOLE_DEBUG_LOGLEVEL` environment variable to one of the following values:

 - `0` (default) uses no logging.
 - `1` log single line per request for server-side errors (status-code 5xx).
 - `2` log single line per request for client-side and server-side errors (status-code 4xx/5xx).
 - `3` log single line per request for all requests (status-code 4xx/5xx).
 - `4` log details per request for server-side errors (status-code 5xx).
 - `5` log details per request for client-side and server-side errors (status-code 4xx/5xx).
 - `6` log details per request for all requests (status-code 4xx/5xx).

 A single line logging has the following information:
 - Remote endpoint (IP + port) of the request. Note that reverse proxies may hide the actual remote endpoint of the client's browser.
 - HTTP method and URL
 - Status code of the response (websocket connections are hijacked, so no response is shown)
 - Duration of the request

The detailed logging also includes all request and response headers (if any).

The debug log shows `REDACTED` in place of:

 - the values of the `Authorization`, `Cookie`, `Proxy-Authorization`, `Set-Cookie` and `X-Amz-Security-Token` headers;
 - in the URL of the request: a password, the values of the parameters `access_token`, `accessKey`, `AWSAccessKeyId`,
   `secretKey`, `Signature`, `sts`, `sts_a`, `sts_s`, `X-Amz-Credential`, `X-Amz-Security-Token` and `X-Amz-Signature`,
   and all that follows a path segment named `download-shared-object`, which in the link of a shared object is its
   presigned URL;
 - the same in the URLs of the `Content-Location`, `Location`, `Referer`, `X-Envoy-Original-Path`, `X-Forwarded-Uri`,
   `X-Original-Uri`, `X-Original-Url` and `X-Rewrite-Url` headers.

This list covers the credentials that the console itself reads or issues. The debug log does not recognize a credential
that a client sends in any other place or under any other name, so treat it as sensitive.
 
# Contribute to console Project

Please follow console [Contributor's Guide](https://github.com/minio/console/blob/master/CONTRIBUTING.md)
