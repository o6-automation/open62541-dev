# open62541 Sample Server and Sample LDS

Two programs for OPC UA interoperability (IOP) testing:

- **`sample_server`**: a server with the open62541 features that matter for
  IOP testing. It offers every SecurityPolicy (including all ECC policies),
  GDS PushManagement and Role-Based Access Control. Its address space has all
  built-in DataTypes as scalars, arrays and matrices, custom DataTypes,
  Methods, events and Alarms & Conditions. It also supports historical access,
  PubSub, file transfer and LogObjects. It listens on port **4841**.
- **`sample_lds`**: a Local Discovery Server on port **4840**. The sample
  server registers there, and clients find it with FindServers.

Both programs load the DI companion specification (OPC 10000-100, see
[8.16](#816-di-companion-specification)).

This document describes the build, every command line option, the settings
compiled into the programs, the files they create and the complete address
space.

Contents:

1. [Quick Start](#1-quick-start)
2. [Build](#2-build)
3. [Command Line](#3-command-line)
4. [Files and Directories](#4-files-and-directories)
5. [Discovery (LDS)](#5-discovery-lds)
6. [Security](#6-security)
7. [Server Settings](#7-server-settings)
8. [Address Space](#8-address-space)
9. [PubSub](#9-pubsub)
10. [Troubleshooting and Limitations](#10-troubleshooting-and-limitations)

## 1. Quick Start

```sh
# Build (see section 2 for all options)
mkdir build && cd build
cmake -DUA_BUILD_EXAMPLES=ON -DUA_NAMESPACE_ZERO=FULL -DUA_ENABLE_ENCRYPTION=OPENSSL \
      -DUA_ENABLE_DRIVER_GDS_RECEIVER=ON -DUA_ENABLE_RBAC=ON \
      -DUA_ENABLE_PUBSUB_FILE_CONFIG=ON ..
make sample_server sample_lds

# Create the certificates (./pki and ./pki_lds) and exchange them
./bin/examples/sample_server --create-certificates
./bin/examples/sample_lds --create-certificates

# Terminal 1: the LDS, trusting the certificate of the sample server
./bin/examples/sample_lds --trust pki/ApplCerts/own/certs/sample_server_rsa.der

# Terminal 2: the sample server, trusting the certificate of the LDS
./bin/examples/sample_server --trust pki_lds/ApplCerts/own/certs/sample_lds_rsa.der
```

The sample server registers at `opc.tcp://127.0.0.1:4840` right after startup
and then every 60 seconds, so the order in which the programs start does not
matter. The server logs `RegisterServer2 succeeded`. A client that calls
FindServers on `opc.tcp://<host>:4840` gets the sample server and its
DiscoveryUrl.

The registration is encrypted, and each side checks the certificate of the
other. For a quick test without certificate handling, start both programs with
`--trust-all`. The programs refuse to start if another server already listens
on their port (see 10).

The Python counterparts of both programs are in the o6 SDK
(`examples/advanced_applications/sample_server`). The C and Python programs
work with each other in every combination.

Credentials for the sample server: anonymous, `user1`/`password`, `admin`/`admin`
(SecurityAdmin), `operator`/`operator` and more (see
[6.5](#65-users-and-roles)).

## 2. Build

Both programs are regular open62541 examples (`UA_BUILD_EXAMPLES=ON`). The
sample server needs `UA_NAMESPACE_ZERO=FULL` and
`UA_ENABLE_SUBSCRIPTIONS_EVENTS`. All other features are optional. Missing
features are compiled out and reported in the log at startup.

| CMake option | Recommended | Effect in the sample server |
|--------------|-------------|-----------------------------|
| `UA_NAMESPACE_ZERO` | `FULL` | Required |
| `UA_ENABLE_ENCRYPTION` | `OPENSSL` | Encrypted SecurityPolicies. OpenSSL is the only backend with every ECC policy. With `MBEDTLS` (>= 3.0) the AEAD, Curve25519 and Curve448 policies are missing. Without encryption only None is offered. |
| `UA_ENABLE_DRIVER_GDS_RECEIVER` | `ON` | GDS PushManagement |
| `UA_ENABLE_RBAC` | `ON` | Role-Based Access Control (experimental) |
| `UA_ENABLE_PUBSUB` | `ON` (default) | PubSub publisher and subscriber |
| `UA_ENABLE_PUBSUB_INFORMATIONMODEL` | `ON` (default with PubSub) | PublishSubscribe Object |
| `UA_ENABLE_PUBSUB_FILE_CONFIG` | `ON` | `--pubsub-config` |
| `UA_ENABLE_MQTT` | `ON` | `--mqtt-url` (needs the mqtt-c submodule) |
| `UA_ENABLE_JSON_ENCODING` | `ON` (default) | JSON NetworkMessages over MQTT |
| `UA_ENABLE_HISTORIZING` | `ON` (default) | Historical access |
| `UA_ENABLE_DRIVER_FILE_TRANSFER` | `ON` (default) | File transfer (Part 20) |
| `UA_ENABLE_DRIVER_MDNS_MDNSD` / `UA_ENABLE_DRIVER_MDNS_AVAHI` | automatic | mDNS in `sample_lds --mdns` (needs the mdnsd submodule or Avahi) |
| `UA_ENABLE_DIAGNOSTICS`, `UA_ENABLE_AUDITING` | `ON` (default) | Diagnostics and audit events |

### 2.1 Features from Pending Pull Requests

The programs are written against master. Some features of the IOP build come
from pull requests that are not merged yet. Without them the code is compiled
out or the feature is reduced, and the log says so at startup:

| Feature | Needs | On master |
|---------|-------|-----------|
| LogObjects (Part 26, 8.12) | LogObject driver, PR #8632 (`UA_ENABLE_DRIVER_LOGOBJECT`) | No LogObjects |
| GDS PullManagement (6.3) | GDS Pull driver, PR #8452 (`UA_ENABLE_DRIVER_GDS_PULL`) | No `--gds-pull` |
| AccessRestrictions (8.15) | AccessRestrictions in the services (o6 branch `rbac-hardening/3-access-restrictions`) | SigningRequired and EncryptionRequired are not restricted |
| PubSubConfiguration FileType with CloseAndUpdate (9.2) | PubSub file configuration 2, PR #8516 | Only ReserveIds; `--pubsub-config` with the limitation in 9.2 |
| MQTT login and TLS (`--mqtt-username`) | PR #8641 | The broker login is not sent |
| `Server registered` log and LDS-ME announcements of the LDS (5.2, 5.3) | `discoveryNotificationCallback` for RegisterServer (IOP report F-03) | Registrations work, but are neither logged nor announced over mDNS |

The DI companion specification is generated from `deps/ua-nodeset/DI` by
`examples/nodeset` (only with `UA_NAMESPACE_ZERO=FULL`) and compiled into both
programs. A `sample_lds` built without the full namespace zero logs a warning
and runs without DI. With `-DUA_INFORMATION_MODEL_AUTOLOAD=DI` the library
loads DI into every server, and the programs use that instead.

Full build used for the IOP tests:

```sh
cmake -DCMAKE_BUILD_TYPE=RelWithDebInfo \
      -DUA_BUILD_EXAMPLES=ON \
      -DUA_NAMESPACE_ZERO=FULL \
      -DUA_ENABLE_ENCRYPTION=OPENSSL \
      -DUA_ENABLE_DRIVER_GDS_RECEIVER=ON \
      -DUA_ENABLE_RBAC=ON \
      -DUA_ENABLE_PUBSUB=ON \
      -DUA_ENABLE_PUBSUB_INFORMATIONMODEL=ON \
      -DUA_ENABLE_PUBSUB_FILE_CONFIG=ON \
      -DUA_ENABLE_SUBSCRIPTIONS_EVENTS=ON \
      -DUA_ENABLE_HISTORIZING=ON \
      -DUA_ENABLE_MQTT=ON \
      ..
make sample_server sample_lds
```

With the branches of 2.1 add `-DUA_ENABLE_DRIVER_LOGOBJECT=ON` and
`-DUA_ENABLE_DRIVER_GDS_PULL=ON`. On macOS add `-DOPENSSL_ROOT_DIR=$(brew --prefix openssl@3)`. The full
namespace zero needs the `deps/ua-nodeset` submodule
(`git submodule update --init --recursive`).

Sources in `examples/sample_server/`:

| File | Content |
|------|---------|
| `main.c` | Command line, server configuration, startup order, LDS registration |
| `security.c` | Certificates, SecurityPolicies, Endpoints, trust lists, users, Roles, GDS Receiver, registration client |
| `addressspace.c` | Static, dynamic, DataAccess and custom DataType nodes, simulation, browse nodes |
| `methods.c` | Methods including the asynchronous one |
| `events.c` | Event type, periodic events, Alarms & Conditions |
| `extras.c` | Historical access, file transfer, LogObjects, RBAC nodes |
| `pubsub.c` | PubSub configuration |
| `sample_lds.c` | The Local Discovery Server |
| `sample_util.c/.h` | Helpers of both programs (directories, host name, certificates) |

## 3. Command Line

### 3.1 sample_server

| Option | Default | Description |
|--------|---------|-------------|
| `--port <port>` | `4841` | TCP port of the server |
| `--hostname <name>` | system host name | Host name in the certificates |
| `--dns-name <name>` | | Additional DNS name in the certificates and the DiscoveryUrls, for example the FQDN (can be given up to 8 times) |
| `--app-uri <uri>` | `urn:open62541:SampleServer` | ApplicationUri (also in the certificates) |
| `--log-level <level>` | `info` | `trace`, `debug`, `info`, `warning`, `error`, `fatal` |
| **Security** | | |
| `--pki <dir>` | `./pki` | Own certificates and trust lists |
| `--cert <file> --key <file>` | created | RSA application certificate and private key (DER or PEM). The ECC certificates are always created in the PKI directory. |
| `--trust <cert>` | | Add a certificate to the trust list of the application certificates, for example the certificate of the LDS or of a client (can be given up to 32 times) |
| `--trust-all` | off | Accept every client, user and LDS certificate |
| `--create-certificates` | | Create the application certificates of all key types, print their paths and exit |
| `--no-none` | off | No Endpoint for SecurityPolicy#None (GetEndpoints still works) |
| `--deprecated` | off | Also offer Basic128Rsa15 and Basic256 |
| `--allow-none-password` | off | Accept UserName tokens on unencrypted channels |
| **Discovery** | | |
| `--lds <url>` | `opc.tcp://127.0.0.1:4840` | LDS to register at. The default uses the IPv4 address because open62541 connects only to the first address of a host name, and `localhost` can resolve to `::1` first. |
| `--no-lds` | off | Do not register at an LDS |
| `--lds-none` | off | Register over SecurityPolicy#None instead of Basic256Sha256/SignAndEncrypt |
| `--lds-interval <s>` | `60` | Re-registration interval |
| **GDS PullManagement** | | (needs `UA_ENABLE_DRIVER_GDS_PULL`, see 6.3) |
| `--gds-pull <url>` | | Pull the application certificate and the trust list from this GDS |
| `--gds-pull-app-id <id>` | | ApplicationId of the registration at the GDS, a NodeId with the namespace index of the GDS (`ns=4;g=...` at the Unified Automation GDS) |
| `--gds-pull-group <id>` | `ns=2;i=615` | CertificateGroup at the GDS (DefaultApplicationGroup) |
| `--gds-pull-username <name>`, `--gds-pull-password <password>` | anonymous | Login at the GDS |
| `--gds-pull-interval <s>` | `300` | Pull interval (min. 10) |
| **PubSub** | | |
| `--no-pubsub` | off | Disable PubSub |
| `--pubsub-url <url>` | `opc.udp://224.0.0.22:4840/` | `opc.udp://` or `opc.eth://` address of the connection |
| `--pubsub-interface <if>` | | Network interface of the connection |
| `--publisher-id <id>` | `62541` | UInt16 PublisherId |
| `--subscribe-to <id>` | own PublisherId | PublisherId the DataSetReader listens to |
| `--publishing-interval <ms>` | `1000` | PublishingInterval of the WriterGroup |
| `--pubsub-config <file>` | | Load the PubSub configuration from the file, save it on shutdown |
| `--pubsub-eth <url>` | | Additional Layer 2 connection, e.g. `opc.eth://01-00-5E-00-00-01` (needs `CAP_NET_RAW`) |
| `--pubsub-eth-interface <if>` | | Network interface of the Layer 2 connection |
| `--mqtt-url <url>` | | Publish UADP and JSON to the MQTT broker `opc.mqtt://<host>:<port>` (needs `UA_ENABLE_MQTT`) |
| `--mqtt-username <name>`, `--mqtt-password <password>` | | Login at the broker |
| `--mqtt-publisher-id <id>` | `o6-automation-open62541-SampleServer` | String PublisherId of the MQTT connections |
| `--mqtt-interval <ms>` | 5000 | PublishingInterval of the MQTT WriterGroups (KeepAlive ten times as long). A broker is usually shared, so MQTT publishes slower than UDP and Ethernet |
| **Other** | | |
| `--files <dir>` | `./sample_files` | Directory served by the file transfer |
| `--simulation-interval <ms>` | `1000` | Update interval of the dynamic values (min. 10) |
| `--event-interval <ms>` | `5000` | Interval of the periodic events, `0` disables them |
| `--reverse-connect <url>` | | Open a reverse connection to a client (`opc.tcp://client:port`) |
| `--help` | | Show the help |

### 3.2 sample_lds

| Option | Default | Description |
|--------|---------|-------------|
| `--port <port>` | `4840` | TCP port of the LDS |
| `--hostname <name>` | system host name | Host name in the certificate and in the mDNS announcement |
| `--dns-name <name>` | | Additional DNS name in the certificate and the DiscoveryUrls, for example the FQDN (can be given up to 8 times) |
| `--app-uri <uri>` | `urn:open62541:SampleLDS` | ApplicationUri |
| `--log-level <level>` | `info` | Log level. Re-registrations are logged at `debug`. |
| `--pki <dir>` | `./pki_lds` | Own certificate and trust lists |
| `--trust <cert>` | | Add a certificate of a registering server to the trust list (can be given up to 32 times) |
| `--trust-all` | off | Accept every certificate |
| `--create-certificates` | | Create the application certificate, print its path and exit |
| `--cleanup-timeout <s>` | `3600` | Remove servers that did not re-register within the timeout, `0` = never (min. 10) |
| `--mdns` | off | Announce the LDS and the registered servers over multicast DNS and list the discovered servers (LDS-ME) |
| `--mdns-interface <if>` | | Network interface for mDNS |
| `--gds-pull <url>`, `--gds-pull-app-id <id>`, `--gds-pull-group <id>`, `--gds-pull-username <name>`, `--gds-pull-password <password>`, `--gds-pull-interval <s>` | | GDS PullManagement as in the sample server (6.3). The LDS gets the trust list of the GDS (its CA and CRL), so servers with a certificate of the GDS can register. |
| `--help` | | Show the help |

Both programs stop cleanly with Ctrl-C (SIGINT) or SIGTERM. The sample server
then saves the PubSub configuration (with `--pubsub-config`) and deregisters
at the LDS.

## 4. Files and Directories

All paths are relative to the working directory.

```
pki/                                    sample_server (--pki)
  ApplCerts/
    own/certs/sample_server_<type>.der  application certificates (7 key types)
    own/private/sample_server_<type>.key private keys (unencrypted DER)
    trusted/{certs,crl}/                trusted client and LDS certificates
    issuer/{certs,crl}/                 CA certificates
    rejected/certs/                     rejected client certificates
  UserTokenCerts/                       same layout for X509 user certificates
pki_lds/                                sample_lds (--pki)
  ApplCerts/own/certs/sample_lds_rsa.der
  ApplCerts/trusted/certs/              trusted certificates of registering servers
  ApplCerts/rejected/certs/             rejected registering servers
sample_files/                           file transfer root (--files)
  README.txt, data/numbers.csv, data/large.bin (1 MiB), upload/
<file given with --pubsub-config>       PubSub configuration (UABinaryFileDataType)
```

The certificates are created at the first start and reused afterwards. A
certificate that does not match the ApplicationUri or lacks one of the DNS
names (`--hostname`, `--dns-name`) is recreated. Delete the `own` folders to
force new certificates. The files below `sample_files` are only created if they do not
exist.

## 5. Discovery (LDS)

### 5.1 Registration

The sample server registers at the LDS with RegisterServer2 (with a fallback
to RegisterServer):

- At startup and every `--lds-interval` seconds (default 60). The LDS removes
  servers that do not re-register within its `--cleanup-timeout` (default one
  hour).
- The RegisteredServer contains the ServerUri (`urn:open62541:SampleServer`),
  the ProductUri, the ServerName, the type Server and the DiscoveryUrls: one
  `opc.tcp://<name>:4841` per `--dns-name`, then `opc.tcp://<hostname>:4841`,
  which the TCP layer derives from the host name.
- The registration opens only a SecureChannel (no Session). It uses
  **Basic256Sha256 with SignAndEncrypt and the RSA application certificate**
  of the sample server, as OPC UA Part 4 (5.4.5) requires for RegisterServer.
  `--lds-none` registers over SecurityPolicy#None instead, for an LDS without
  encryption.
- The registration uses the certificate of the running Basic256Sha256
  SecurityPolicy, so it follows a certificate that a GDS pushed.
- The sample server verifies the certificate of the LDS against its own trust
  list (`pki/ApplCerts`). Trust it with `--trust <cert>` or by moving it from
  `pki/ApplCerts/rejected/certs` to `trusted/certs`. Otherwise the
  registration fails with Bad_CertificateUntrusted. `--trust-all` accepts
  every LDS certificate.
- On shutdown the server deregisters (`IsOnline = false`) and waits up to
  two seconds for the request to complete.

### 5.2 The Sample LDS

- ApplicationType DiscoveryServer, ApplicationUri `urn:open62541:SampleLDS`.
- SecurityPolicies None, Basic256Sha256, Aes128_Sha256_RsaOaep and
  Aes256_Sha256_RsaPss with Sign and SignAndEncrypt (7 Endpoints) and an RSA
  certificate created in `pki_lds`. Anonymous access, and the user
  `admin`/`admin` (SecurityAdmin) for the GDS PushManagement (6.6), which the
  LDS offers like the sample server.
- The certificate of a registering server must be in the trust list. Without
  it the SecureChannel is rejected and the certificate is copied to
  `pki_lds/ApplCerts/rejected/certs`. There are three ways to trust it:
  - `--trust <cert>` copies the certificate into the trust list at startup.
  - Move it from `rejected/certs` to `trusted/certs`. Linux picks this up at
    runtime; restart the LDS on other platforms.
  - `--trust-all` accepts every certificate.
- Services: FindServers (returns the LDS itself and every registered server),
  GetEndpoints, RegisterServer, RegisterServer2 and, with `--mdns`,
  FindServersOnNetwork.
- Registrations and removals are logged:
  `Server registered: <ServerUri> at <DiscoveryUrl>`, `Server removed: <ServerUri>`
  (only with the fix of 2.1; on master the callback is not called).
- The DI companion specification is loaded in namespace 2
  (`http://opcfoundation.org/UA/DI/`, see 8.16).

### 5.3 Multicast Discovery (LDS-ME)

With `--mdns` (if compiled with `UA_ENABLE_DISCOVERY_MULTICAST`) the LDS adds
the mDNS driver:

- It announces itself as `SampleLDS-<hostname>` with the capability `LDS` and
  the DiscoveryUrl `opc.tcp://<hostname>:4840`.
- It listens for `_opcua-tcp._tcp` announcements (and queries them every 30 s)
  and lists the discovered servers in FindServersOnNetwork.
- It announces every registered server (OPC UA Part 12, LDS-ME) and retracts
  it when the server deregisters or is removed by the cleanup. The mDNS name is
  the MdnsServerName of the RegisterServer2 request, otherwise the first
  ServerName (1..63 characters). The first `opc.tcp://` DiscoveryUrl and the
  ServerCapabilities of the request are announced. open62541 stores the
  registrations but does not publish them, so `sample_lds` forwards them to
  the mDNS driver itself.

The sample server does not send an MdnsDiscoveryConfiguration, so it appears
as `open62541 Sample Server` without capabilities. On systems where another
mDNS responder uses port 5353 (macOS, Avahi), announcing may fail.

### 5.4 Using Another LDS

The sample server works with any Part 12 LDS, for example the OPC Foundation
LDS. Pass its URL with `--lds opc.tcp://<host>:4840` and trust
`pki/ApplCerts/own/certs/sample_server_rsa.der` in that LDS. Trust the
certificate of that LDS with `--trust <cert>`. With `--no-lds` the server does
not register at all.

## 6. Security

### 6.1 Application Certificates

| Certificate (`pki/ApplCerts/own/certs/`) | Key | SecurityPolicies |
|------------------------------------------|-----|------------------|
| `sample_server_rsa.der` | RSA 2048 | None, Basic256Sha256, Aes128_Sha256_RsaOaep, Aes256_Sha256_RsaPss (Basic128Rsa15, Basic256 with `--deprecated`) |
| `sample_server_nistP256.der` | NIST P-256 | ECC_nistP256, ECC_nistP256_AesGcm, ECC_nistP256_ChaChaPoly |
| `sample_server_nistP384.der` | NIST P-384 | ECC_nistP384 |
| `sample_server_brainpoolP256r1.der` | brainpoolP256r1 | ECC_brainpoolP256r1 |
| `sample_server_brainpoolP384r1.der` | brainpoolP384r1 | ECC_brainpoolP384r1 |
| `sample_server_curve25519.der` | Ed25519 | ECC_curve25519 |
| `sample_server_curve448.der` | Ed448 | ECC_curve448 |

Every certificate is self-signed and valid for five years. It has the
subject `C=DE, O=open62541, CN=open62541 Sample Server (<type>)` and the
SubjectAltNames `URI:<ApplicationUri>`, `DNS:<hostname>`, `DNS:<name>` for
every `--dns-name`, `DNS:localhost` and `IP:127.0.0.1`. ECC certificates carry
the keyAgreement key usage. Clients that check the host name accept every URL
with one of these names.

### 6.2 SecurityPolicies and Endpoints

Every policy except None is offered with Sign and SignAndEncrypt. With
OpenSSL that makes 23 Endpoints: None, plus 11 policies with 2 modes each.
ECC_nistP256, ECC_nistP384 and the Brainpool policies are deprecated in OPC
UA Part 7 (superseded by the AEAD variants) and are logged as deprecated at
startup. With `--no-none` the None policy stays available for
GetEndpoints/FindServers, but no None Endpoint is offered.

### 6.3 Trust Lists

The trust lists use the filestore below `pki/`. `ApplCerts` holds the client
application certificates and `UserTokenCerts` the X509 user certificates:

- An untrusted client certificate is rejected with Bad_SecurityChecksFailed
  and copied to `pki/ApplCerts/rejected/certs`.
- To trust it, move it to `pki/ApplCerts/trusted/certs`. Linux picks this up
  at runtime; restart on other platforms. Alternatively pass it with
  `--trust <cert>` or push it with a GDS.
- The same trust list verifies the certificate of the LDS (see 5.1).
- CA certificates go to `issuer/certs` or `trusted/certs`, CRLs to the
  matching `crl` folders.
- GDS PullManagement (build with `UA_ENABLE_DRIVER_GDS_PULL`): with
  `--gds-pull <url> --gds-pull-app-id <id>` the server pulls a CA-signed
  certificate and the trust list of the GDS every `--gds-pull-interval`
  seconds (default 300). The application must be registered at the GDS; the
  ApplicationId and `--gds-pull-group` (default `ns=2;i=615`, the
  DefaultApplicationGroup) use the namespace indices of the GDS. A
  self-signed certificate is replaced also if the GDS reports no update. The
  GDS trust list is added to the local one, so manually trusted certificates
  stay. Trust the GDS certificate with `--trust` for the first connection.
  `--gds-pull-username`/`--gds-pull-password` log in at the GDS (anonymous
  requests often wait for manual approval). The certificate is stored like a
  pushed one, open requests in `pki/gds_pull_pending.txt`. A server with a
  GDS certificate needs an LDS that knows the CA of the GDS; the sample LDS
  gets it with the same options. Example (IOP):
  `--trust UaGDS.der --gds-pull opc.tcp://<gds>:48060 --gds-pull-app-id
  "ns=4;g=<guid>" --gds-pull-username root --gds-pull-password <password>`.
- Alternatively `gds_pull.py` of the o6 sample programs installs them
  (`--layout c --pki pki --cert-name sample_server_rsa`). The program keeps a
  stored certificate that contains the ApplicationUri and the DNS names.
- The limits are 4 MiB for the trust list and 1000 rejected certificates.
- `--trust-all` accepts every certificate. The GDS then has no trust list to
  manage (see 6.6).

### 6.4 User Tokens

Every Endpoint offers three UserTokenPolicies, each once. On a secured Endpoint
the token uses the SecurityPolicy of the Endpoint. On the None Endpoint the
UserName and X509 tokens are encrypted with Basic256Sha256:

- **Anonymous**
- **UserName**. Rejected on unencrypted channels unless
  `--allow-none-password` is given.
- **X509**. Accepted for certificates trusted in `pki/UserTokenCerts` (or
  all with `--trust-all`).

A user can re-activate a Session with the same identity. A different user is
rejected with Bad_IdentityChangeNotSupported.

### 6.5 Users and Roles

| User | Password | Roles (besides Anonymous) |
|------|----------|---------------------------|
| (anonymous) | | Anonymous |
| `user1` | `password` | AuthenticatedUser |
| `user2` | `password1` | AuthenticatedUser |
| `admin` | `admin` | AuthenticatedUser, SecurityAdmin, ConfigureAdmin |
| `operator` | `operator` | AuthenticatedUser, Operator |
| `engineer` | `engineer` | AuthenticatedUser, Engineer |
| `supervisor` | `supervisor` | AuthenticatedUser, Supervisor |
| `observer` | `observer` | AuthenticatedUser, Observer |

Every Session also holds Anonymous. A signed or encrypted SecureChannel with an
accepted client certificate adds TrustedApplication. The mappings are
UserName identity rules of the well-known Roles. The server creates the
Roles, and the sample replaces their identity mapping rules with
`UA_Server_updateRole` after the server is created.
They are visible in `Server/ServerCapabilities/RoleSet`. The RoleSet Methods
(AddRole, AddIdentity, ...) require SecurityAdmin and an encrypted
SecureChannel.

`allPermissionsForAnonymous` is true. Nodes without RolePermissions are
accessible for every Session. Only the nodes below `SampleServer/AccessControl`
(see 8.15) and the GDS PushManagement are restricted.

### 6.6 GDS PushManagement

The GDS Receiver provides the `Server/ServerConfiguration` Object:

| Method / Object | Notes |
|-----------------|-------|
| UpdateCertificate | RSA certificate types (RsaMin, RsaSha256) of the DefaultApplicationGroup |
| CreateSigningRequest | RSA only. With RegenerateKey a new key is created. |
| GetRejectedList | Rejected certificates of both groups (empty with `--trust-all`) |
| ApplyChanges | Applies the pending transaction |
| CertificateGroups/DefaultApplicationGroup/TrustList | Open, Read, Write, Close, CloseAndUpdate, AddCertificate, RemoveCertificate, OpenWithMasks |
| CertificateGroups/DefaultUserTokenGroup/TrustList | Same for the user certificates |

- All Methods need the SecurityAdmin Role (user `admin`) and an encrypted
  SecureChannel. Other users get Bad_UserAccessDenied.
- Trust list changes are written to the filestore and persist. A pushed trust
  list replaces the folders; certificates given with `--trust` are copied in
  again at the next start.
- A pushed (or pulled) RSA certificate replaces the certificate of every
  SecurityPolicy that used the replaced one: the RsaSha256 and the RsaMin
  policies (Basic128Rsa15, Basic256) and SecurityPolicy#None, without a
  restart.
- A pushed RSA application certificate is written to
  `pki/ApplCerts/own/certs/sample_server_rsa.der` (LDS: `sample_lds_rsa.der`),
  a new private key (UpdateCertificate with a key, or CreateSigningRequest with
  RegenerateKey) to `own/private`. The files that are replaced first are kept
  as `*.selfsigned`. After a restart the pushed certificate is used again,
  also if it lacks a `--dns-name`/`--hostname` (a warning is logged).
- A Client has to write the trust list and the certificate in separate
  transactions (each followed by ApplyChanges): the TrustList cannot be opened
  while an UpdateCertificate waits for ApplyChanges (Bad_TransactionPending,
  Part 12 7.8.2.2).
- The ECC certificates cannot be pushed, because the receiver supports only
  the RSA certificate types.
- With `--trust-all` the TrustList Methods return Bad_NotSupported and
  GetRejectedList returns an empty list.

## 7. Server Settings

Settings compiled into the sample server. Everything else is the open62541
default (`UA_ServerConfig_setDefault`).

| Setting | Value |
|---------|-------|
| ApplicationUri / ProductUri | `urn:open62541:SampleServer` / `https://open62541.org/SampleServer` |
| ApplicationName / ProductName | `open62541 Sample Server` |
| Server URL | `opc.tcp://:<port>` (all interfaces); DiscoveryUrls `opc.tcp://<dns-name>:<port>` (each `--dns-name`) and `opc.tcp://<hostname>:<port>` |
| maxSecureChannels / maxSessions | 200 / 200 |
| maxSessionTimeout | 1 h (default) |
| maxSecurityTokenLifetime | 10 min (default) |
| Subscriptions | max. 1024 total, 64 per Session (defaults) |
| publishingIntervalLimits | 10 ms .. 1 h |
| lifeTimeCountLimits / keepAliveCountLimits | 3 .. 15000 / 1 .. 100 (defaults) |
| MonitoredItems | max. 32768 total and per Subscription (defaults) |
| samplingIntervalLimits | 10 ms .. 24 h |
| queueSizeLimits | 1 .. 10000 |
| maxNotificationsPerPublish | 1000 (default) |
| asyncOperationTimeout | 120 s (default). LongRunning calls are limited to 60 s. |
| Auditing | enabled (`auditingEnabled`) |
| History capabilities | AccessHistoryData, InsertData, ReplaceData, UpdateData, DeleteRaw; maxReturnDataValues unlimited |
| History storage | in memory, 1000 values per response, every written value is stored (VALUESET) |
| ServerLog (LogObject) | 5000 records, minimum severity 51 (Information), no time limit |
| SampleServerLog | 15000 records, kept for 24 h |
| maxLogRecordsPerCall | 1000 (default) |
| Trust list limits | 4 MiB, 1000 rejected certificates |
| File transfer | max. 8 directory levels, 10000 nodes, 64 open handles per Session, 16 per file, 1 MiB per Read/Write (defaults) |
| Namespace of the sample nodes | `http://open62541.org/SampleServer/` (index 2) |
| DI namespace | `http://opcfoundation.org/UA/DI/` (index 3) |

The LDS uses the open62541 defaults plus the settings in 5.2.

## 8. Address Space

The sample nodes are below `Objects/SampleServer` in the namespace
`http://open62541.org/SampleServer/` (namespace index 2). Most nodes have string
NodeIds that follow the browse path, for example `ns=2;s=Static.Scalar.Int32`.
Folders are FolderType Objects and reference their children with Organizes.

| Folder | NodeId prefix | Section |
|--------|---------------|---------|
| Info | `Info` | 8.1 |
| Static/Scalar, Array, Matrix | `Static.Scalar`, `Static.Array`, `Static.Matrix` | 8.2 |
| Static/Structures, Enumerations, CustomTypes | `Static.Structures`, ... | 8.3 |
| Static/AccessLevels | `Static.AccessLevels` | 8.4 |
| Dynamic | `Dynamic` | 8.5 |
| DataAccess | `DataAccess` | 8.6 |
| Methods | `Methods` | 8.7 |
| Events | `Events` | 8.8 |
| Alarms | `Alarms` | 8.9 |
| History | `History` | 8.10 |
| FileTransfer | `FileTransfer` | 8.11 |
| SampleServerLog | `SampleServerLog` | 8.12 |
| PubSub | `PubSub` | 9 |
| References | `References` | 8.13 |
| AccessControl | `AccessControl` | 8.15 |

### 8.1 Info

- `Info.Features` (String[]): the features compiled into the server
- `Info.Users` (String[]): the credentials of 6.5

### 8.2 Built-in DataTypes

`Static/Scalar`, `Static/Array` (10 elements) and `Static/Matrix` (3x3)
contain one Variable per DataType. The NodeId is `Static.<Folder>.<Name>`, for
example `ns=2;s=Static.Matrix.Double`. All of them are readable and writable,
and a written value is kept.

| Name | DataType | Value |
|------|----------|-------|
| Boolean, SByte, Byte, Int16, UInt16, Int32, UInt32, Int64, UInt64, Float, Double | the built-in type | derived from the index |
| String | String | `String <n>` |
| DateTime | DateTime | current time minus n seconds |
| Guid | Guid | deterministic |
| ByteString | ByteString | 16 bytes |
| XmlElement | XmlElement | `<Value>n</Value>` |
| NodeId | NodeId | alternating numeric, string, GUID and opaque identifiers |
| ExpandedNodeId | ExpandedNodeId | alternating with NamespaceUri and with namespace index |
| StatusCode | StatusCode | Good, GoodClamped, Uncertain..., Bad... |
| QualifiedName | QualifiedName | `2:Name<n>` |
| LocalizedText | LocalizedText | alternating `en-US` and `de-DE` |
| ExtensionObject | Structure (i=22) | a Range |
| DataValue | DataValue | Int32 with SourceTimestamp |
| Variant | BaseDataType (i=24) | Double (arrays: Variants) |
| DiagnosticInfo | DiagnosticInfo | AdditionalInfo and InnerStatusCode |
| Duration | Duration | Double |
| UtcTime | UtcTime | DateTime |
| LocaleId | LocaleId | String |
| Number | Number (abstract) | Double |
| Integer | Integer (abstract) | Int64 |
| UInteger | UInteger (abstract) | UInt64 |

### 8.3 Structures, Enumerations and Custom DataTypes

Each DataType has a scalar (`<Name>`) and an array (`<Name>Array`, three
elements) Variable.

- `Static/Structures`: Range, EUInformation, TimeZoneDataType, Argument,
  EnumValueType, BuildInfo, ServerStatusDataType, KeyValuePair, ThreeDVector,
  ThreeDCartesianCoordinates, XVType, ComplexNumberType,
  DoubleComplexNumberType (if generated)
- `Static/Enumerations`: NodeClass, ServerState, MessageSecurityMode,
  NamingRuleType
- `Static/CustomTypes`: the DataTypes of the sample namespace

| DataType | DataType NodeId | Encoding NodeId | Definition |
|----------|-----------------|-----------------|------------|
| SamplePoint | `ns=2;i=3001` | `ns=2;i=3101` | Structure: X, Y, Z (Double) |
| SampleMeasurement | `ns=2;i=3002` | `ns=2;i=3102` | Structure: Name (String), Value (Double), Timestamp (DateTime), Samples (Double[]), Location (SamplePoint) |
| SampleOptional | `ns=2;i=3003` | `ns=2;i=3103` | StructureWithOptionalFields: Mandatory (Int32), OptionalDouble (Double, optional), OptionalString (String, optional) |
| SampleUnion | `ns=2;i=3004` | `ns=2;i=3104` | Union: IntValue (Int32), StringValue (String), Point (SamplePoint) |
| SampleColor | `ns=2;i=3005` | | Enumeration: Red=0, Green=1, Blue=2, Black=10 (EnumValues Property) |

The DataTypes carry a DataTypeDefinition, and the structures have a Default
Binary encoding Object. Clients decode them without a NodeSet file. The
values alternate which optional fields are present and which union member is
selected.

### 8.4 AccessLevels and StatusCodes

All writable sample Variables have the AccessLevel CurrentRead, CurrentWrite,
StatusWrite and TimestampWrite. So they accept Writes that carry a StatusCode
or timestamps. python-asyncua, for example, sends a SourceTimestamp with every
`write_value`. The ReadWrite Variable is the exception for negative tests.

| Variable | AccessLevel | Notes |
|----------|-------------|-------|
| ReadOnly | CurrentRead | |
| WriteOnly | CurrentWrite, StatusWrite, TimestampWrite | Read returns Bad_UserAccessDenied (open62541 does not return Bad_NotReadable) |
| ReadWrite | CurrentRead, CurrentWrite | A Write with a StatusCode or a timestamp returns Bad_WriteNotSupported |
| NoAccess | none | |
| AnyValue | CurrentRead, CurrentWrite, StatusWrite, TimestampWrite | DataType BaseDataType, ValueRank Any: accepts any value |
| ScalarOrOneDimension | CurrentRead, CurrentWrite, StatusWrite, TimestampWrite | Int32 with ValueRank ScalarOrOneDimension |
| BadStatus | CurrentRead | Value with Bad_DeviceFailure |
| UncertainStatus | CurrentRead | Value with Uncertain_LastUsableValue |

### 8.5 Dynamic

| Folder | Content | Update |
|--------|---------|--------|
| `Dynamic/Scalar`, `Dynamic/Array` | the DataTypes of 8.2 with random values, read-only | every SimulationInterval |
| `Dynamic/Simulation` | Counter (UInt32), Random (0..100), Sine and Cosine (amplitude 100), Sawtooth (0..100), Triangle (0..100), Square (-100/100), all with a period of 20 s; BooleanToggle, Step (Int32 in steps of 10 every 10 ticks), Timestamp (DateTime), Text ("Tick n") | every SimulationInterval |
| | SimulationInterval (Duration, writable, min. 10 ms), SimulationEnabled (Boolean, writable) | control |
| `Dynamic/Fast` | FastCounter, FastRandom (UInt32), FastSine (period 5 s) | every 100 ms |
| `Dynamic/OnRead` | CurrentTime, RandomOnRead (Int32), ReadCounter (UInt32) | computed on every read |

The values are written with the current SourceTimestamp.

### 8.6 DataAccess

| Variable | Type | Properties |
|----------|------|------------|
| Temperature | AnalogItemType (Double) | EURange -40..120, InstrumentRange -50..130, EngineeringUnits °C (UNECE CEL, 4408652). Simulated 10..70 |
| Pressure | AnalogItemType (Double) | EURange 0..10, bar (BAR, 4342098). Simulated 3..7 |
| FlowRate | AnalogItemType (Double) | EURange 0..500, m³/h (MQH, 5067080). Simulated 200..300 |
| Setpoint | DataItemType (Double) | Definition, ValuePrecision 0.1 |
| Switch | TwoStateDiscreteType (Boolean) | TrueState On, FalseState Off |
| Mode | MultiStateDiscreteType (UInt32) | EnumStrings Off, Manual, Automatic, Maintenance |
| Level | MultiStateValueDiscreteType (Int32) | EnumValues 1 Low, 5 Medium, 10 High; ValueAsText |

### 8.7 Methods

The Methods are components of `SampleServer/Methods` (`ns=2;s=Methods.<Name>`).

| Method | Input | Output | Behavior |
|--------|-------|--------|----------|
| Hello | Name (String) | Greeting (String) | `Hello <Name>` |
| Add | A, B (Double) | Sum (Double) | A + B |
| Multiply | A, B (Int32) | Product (Int32) | Bad_OutOfRange on overflow |
| Echo | Value (BaseDataType, any rank) | Value | returns the input |
| NoArguments | | | |
| InputOnly | Text (String) | | logs the text |
| OutputOnly | | Now (DateTime), CallCount (UInt32) | |
| ArraySum | Values (Double[]) | Sum (Double) | |
| ReverseArray | Values (Int32[]) | Reversed (Int32[]) | |
| ScalePoint | Point (SamplePoint), Factor (Double) | Scaled (SamplePoint) | custom structure arguments |
| Fail | StatusCode (StatusCode) | | returns the StatusCode as the Method result |
| LongRunning | Duration (UInt32, ms, max. 60000) | Result (String) | completes asynchronously without blocking the server |

Further Methods: GenerateEvents (8.8) and OperatorCommand (8.15). Every call is
recorded in the SampleServerLog.

### 8.8 Events

- **SampleEventType** (`ns=2;i=4001`, subtype of BaseEventType) with the
  mandatory Properties `2:Counter` (UInt32, `ns=2;i=4002`), `2:Text` (String,
  `ns=2;i=4003`) and `2:Value` (Double, `ns=2;i=4004`).
- **EventSource** (`ns=2;s=Events.EventSource`) is an EventNotifier and a
  notifier of the Server Object, so subscribers on the Server Object receive
  its events too. SourceName is `EventSource`.
- A periodic event every EventInterval (default 5 s). The severity cycles
  through 100, 300, 500, 700 and 900.
- **GenerateEvents**(Count UInt32 1..1000, Severity UInt16 1..1000, Message
  String) emits the events on demand.
- **EventInterval** (`ns=2;s=Events.EventInterval`, Duration, writable). `0`
  stops the periodic events.
- The server emits the standard events too: GeneralModelChangeEvent,
  SemanticChangeEvent, audit events (for example on the RoleSet) and
  LogOverflowEvent.

### 8.9 Alarms & Conditions

The ConditionSource is the **Tank** (`ns=2;s=Alarms.Tank`), an EventNotifier
below the Server Object. Its Variables:

| Variable | Description |
|----------|-------------|
| Level (Double) | Triangle between 0 and 100 with a period of 2 minutes while Simulated is true. Writable when Simulated is false. |
| Simulated (Boolean) | true: simulated Level; false: the written Level is used |
| OverflowSwitch (Boolean) | Writable. Controls the OverflowAlarm |
| OverflowNormalState (Boolean) | The NormalState of the OverflowAlarm (false) |

| Condition | Type | Behavior |
|-----------|------|----------|
| LevelAlarm | ExclusiveLevelAlarmType | Limits HighHigh 90, High 80, Low 20, LowLow 10. Active at or above High / at or below Low. Severity 800 for HighHigh/LowLow, 500 for High/Low. LimitState follows the Level. |
| OverflowAlarm | OffNormalAlarmType | Active while OverflowSwitch is true, severity 900 |

Both conditions are components of the Tank (browse name `2:LevelAlarm` /
`2:OverflowAlarm`, numeric NodeIds in namespace 2). They are enabled at
startup and evaluated every second. They support Enable, Disable, Acknowledge,
Confirm, AddComment and ConditionRefresh on the Server Object. Retain is true
while a condition is active or not acknowledged.

### 8.10 Historical Access

| Variable | Content | Access |
|----------|---------|--------|
| History.Counter (UInt32) | the simulation counter, one value per SimulationInterval | HistoryRead |
| History.Sine (Double) | the sine signal | HistoryRead |
| History.Writable (Double) | the values written by clients | Read, Write, HistoryRead, HistoryUpdate (insert, replace, update, delete raw) |

The history is kept in memory and lost when the server restarts.

### 8.11 File Transfer (Part 20)

- `FileTransfer/FileSystem` (`ns=2;s=FileTransfer.FileSystem`, FileDirectoryType)
  mirrors the `--files` directory. Files are FileType Objects and directories
  FileDirectoryType Objects, referenced with Organizes. Their BrowseNames and
  NodeIds are in namespace 2.
- Directory Methods: CreateDirectory, CreateFile, Delete, MoveOrCopy.
- File Methods: Open (Read 0x1, Write 0x2, EraseExisting 0x4, Append 0x8),
  Close, Read, Write, GetPosition, SetPosition.
- File Properties: Size, Writable, UserWritable, OpenCount, LastModifiedTime,
  MaxByteStringLength, MimeType.
- `FileTransfer/ReadOnlyFile` exposes `README.txt` read-only.
- Prepared content: `README.txt`, `data/numbers.csv`, `data/large.bin` (1 MiB
  for chunked transfers), `upload/` (empty).

### 8.12 LogObjects (Part 26)

- `Server/ServerLog` (`i=19372`) captures the server log output from
  Information upwards (5000 records). Debug and trace output is not captured.
- `SampleServer/SampleServerLog` (`ns=2;s=SampleServerLog`) is an application
  LogObject. It holds Method calls, alarm changes and a heartbeat every
  10 seconds, and is also referenced from `Server/Resources/Logs`. Its records
  are mirrored into the ServerLog.
- Read the records with GetRecords(StartTime, EndTime, MaxReturnRecords,
  MinimumSeverity, RequestMask, ContinuationPoint). Continuation points are
  released with ReleaseContinuationPoint.
- Needs the LogObject driver (`UA_ENABLE_DRIVER_LOGOBJECT`, see 2.1).

### 8.13 References and Views

- `References/Level01` .. `Level20`: 20 nested Folders, each with a `Depth`
  Variable (TranslateBrowsePath, deep Browse)
- `References/ManyNodes`: 1000 UInt32 Variables `Variable0000` ..
  `Variable0999` (Browse with continuation points)
- `Views/SampleView` (`ns=2;s=SampleView`) organizes the Static and Dynamic
  Folders

### 8.14 Standard Objects

The full namespace zero is loaded. Worth noting for IOP tests:

- `Server/ServerCapabilities/RoleSet`: the Roles with their Identities
- `Server/ServerConfiguration`: GDS PushManagement (6.6)
- `Server/ServerDiagnostics`: diagnostics summary and Session diagnostics
- `PublishSubscribe`: PubSub configuration (9)

### 8.15 Access Control

| Node | Anonymous / AuthenticatedUser | Permitted Role | Notes |
|------|-------------------------------|----------------|-------|
| OperatorWritable (Int32) | Browse, Read | Operator: + Write | |
| EngineerOnly (Int32) | not visible | Engineer: Browse, Read, Write | |
| SecurityAdminOnly (Int32) | not visible | SecurityAdmin: Browse, Read, Write | |
| SigningRequired (Int32) | all | | AccessRestriction SigningRequired: Bad_SecurityModeInsufficient on None |
| EncryptionRequired (Int32) | all | | AccessRestriction EncryptionRequired: Bad_SecurityModeInsufficient unless SignAndEncrypt |
| OperatorCommand (Method) | Browse | Operator: + Call | |

The AccessRestrictions of SigningRequired and EncryptionRequired need server
support (see 2.1). On master the server rejects the attribute, the sample logs
`No AccessRestrictions` and both Variables are accessible like the static
nodes.

ConfigureAdmin (user `admin`) has all permissions on OperatorWritable,
EngineerOnly and OperatorCommand. The RolePermissions and
UserRolePermissions Attributes of the nodes can be read.

### 8.16 DI Companion Specification

Both programs load OPC 10000-100 Devices (DI) 1.05.0 (`ModelVersion` 1.5.0,
2025-11-15) from `deps/ua-nodeset/DI/Opc.Ua.Di.NodeSet2.xml`:

| Program | Namespace index | NamespaceUri |
|---------|-----------------|--------------|
| `sample_server` | 3 | `http://opcfoundation.org/UA/DI/` |
| `sample_lds` | 2 | `http://opcfoundation.org/UA/DI/` |

The sample server loads DI after its own namespace, so the sample NodeIds keep
`ns=2`. The NodeIds of DI are those of the nodeset, for example
`ns=3;i=5001` for DeviceSet in the sample server.

- `Objects/DeviceSet`, `Objects/NetworkSet` and `Objects/DeviceTopology`
  (without devices).
- The DI ObjectTypes (TopologyElementType, DeviceType, ComponentType,
  SoftwareUpdateType, LockingServicesType, ...), VariableTypes,
  ReferenceTypes and DataTypes. The DI DataTypes are registered, so their
  values are encoded and decoded.

The startup log shows the index:
`DI companion specification loaded (namespace 3: http://opcfoundation.org/UA/DI/)`.

## 9. PubSub

### 9.1 Demo Configuration

Without `--pubsub-config` the server creates this configuration:

| Component | Settings |
|-----------|----------|
| Connection "SampleServer UADP" | `pubsub-udp-uadp` (or `pubsub-eth-uadp` for `opc.eth://`), address `--pubsub-url`, PublisherId UInt16 62541 |
| WriterGroup "SampleServer WriterGroup" | WriterGroupId 1, PublishingInterval 1000 ms, KeepAliveTime 10000 ms, UADP |
| NetworkMessage content | PublisherId, GroupHeader, WriterGroupId, GroupVersion, NetworkMessageNumber, SequenceNumber, PayloadHeader |
| DataSetWriter "SampleServer DataSetWriter" | DataSetWriterId 1, KeyFrameCount 10 |
| DataSetWriter "SampleServer Heartbeat" | DataSetWriterId 5 in WriterGroup 1, no PublishedDataSet (heartbeat messages), KeyFrameCount 1 |
| DataSetMessage content | Timestamp, Status, MajorVersion, MinorVersion, SequenceNumber; fields as Variant |
| PublishedDataSet "SampleServer PDS" | Counter, Sine, Sawtooth, BooleanToggle, Timestamp, Text (from `Dynamic/Simulation`), Int16, Int32, UInt64, Float, Double, Guid (from `Dynamic/Scalar`) |
| WriterGroup "SampleServer DataSets" | WriterGroupId 2 with the DataSetWriters "AllTypes" (2) and "Structures" (4), KeyFrameCount 1 |
| PublishedDataSet "SampleServer AllTypes" | The 21 built-in types Boolean .. LocalizedText of `Dynamic/Scalar` |
| PublishedDataSet "SampleServer Structures" | SamplePoint, Range, SampleMeasurement (nested), SampleOptional (optional fields), SampleUnion |
| WriterGroup "SampleServer Arrays" | WriterGroupId 3 with the DataSetWriter "Arrays" (3), the 21 built-in types of `Dynamic/Array` |
| ReaderGroup "SampleServer ReaderGroup" | |
| DataSetReader "SampleServer DataSetReader" | PublisherId `--subscribe-to` (UInt16), WriterGroupId 1, DataSetWriterId 1, KeyFrameCount 10, MessageReceiveTimeout 5 x PublishingInterval, DataSetMetaData of the PDS |
| Target Variables | `PubSub/Subscribed/<Field>` (`ns=2;s=PubSub.Subscribed.<Field>`) |

By default the reader receives the server's own messages. To receive another
publisher, set `--subscribe-to` to its PublisherId. It must publish WriterGroup
1 / DataSetWriter 1 with the same fields.

Further connections with the same WriterGroups:

- `--pubsub-eth <url>`: "SampleServer Ethernet" (`pubsub-eth-uadp`, same
  PublisherId) with WriterGroups 1 and 2. The arrays are left out, they do not
  fit into an Ethernet frame. Raw sockets need root or `CAP_NET_RAW`
  (systemd: `AmbientCapabilities=CAP_NET_RAW`).
- `--mqtt-url <url>`: "SampleServer MQTT UADP" (`pubsub-mqtt-uadp`) and
  "SampleServer MQTT JSON" (`pubsub-mqtt-json`) with the String PublisherId
  `--mqtt-publisher-id`. The WriterGroups are named Simulation, DataSets and
  Arrays and publish to `opcua/uadp/data/<PublisherId>/<Group>` and
  `opcua/json/data/<PublisherId>/<Group>` (Part 14 topic tree). The JSON
  WriterGroup and DataSetWriter ids are offset by 10. `--mqtt-username` and
  `--mqtt-password` are passed as the `username`/`password` connection
  properties. DataSetMetaData and status messages are not published over MQTT
  (not implemented in open62541).
  The MQTT WriterGroups publish every 5 s (`--mqtt-interval`), the UDP and
  Ethernet ones with `--publishing-interval`.

### 9.2 Configuration at Runtime

- The configuration is mirrored in the `PublishSubscribe` Object (PubSub
  information model) with the standard Methods (AddConnection, ...).
- `PublishSubscribe/PubSubConfiguration` (`i=25451`) is the
  PubSubConfiguration FileType Object (Part 14 v1.05, 9.1.3.7; needs PR #8516,
  see 2.1). Open with Read
  (0x01) returns the running configuration as UABinaryFileDataType with a
  PubSubConfiguration2DataType body. Open with Read+Write (0x03) or
  Write+EraseExisting (0x06), then Write, then CloseAndUpdate applies the
  element operations (add, match, modify, remove). ReserveIds is supported.
  Parallel readers are possible, and a writer has exclusive access.
- With `--pubsub-config <file>` the configuration is loaded from the file at
  startup (full replace) and written back on shutdown. If the file does not
  exist, the demo configuration is used and the file is created on shutdown.
  The target Variables of 9.1 always exist, so a loaded configuration can use
  them. If the file cannot be loaded, the server starts with the demo
  configuration and keeps the file unchanged (it is not saved on shutdown).
- On master the saved demo configuration cannot be loaded again: the loader
  needs a PublishedDataSet for every DataSetWriter and rejects the heartbeat
  writer (Bad_NotFound, IOP report O-76). PR #8516 replaces the file format.

### 9.3 Network

If the host has no multicast route (for example a VPN takes the multicast
routes, or a laptop without a default route), sending fails with "No route to
host". Use a unicast address for local tests, for example
`--pubsub-url opc.udp://127.0.0.1:4850/`.

## 10. Troubleshooting and Limitations

| Symptom | Cause / Remedy |
|---------|----------------|
| Client connection rejected with Bad_SecurityChecksFailed | The client certificate is not trusted. Move it from `pki/ApplCerts/rejected/certs` to `trusted/certs` (restart outside Linux) or use `--trust-all`. A moved certificate can reappear in `rejected/certs` after the next rejection of another client; it stays trusted (report O-39). |
| `Could not connect to the Discovery server` in the server log | The LDS is not running or not reachable. The server retries every `--lds-interval` seconds. |
| LDS rejects the registration | Trust `pki/ApplCerts/own/certs/sample_server_rsa.der` in the LDS (`--trust`) or start it with `--trust-all`. |
| Registration fails with Bad_CertificateUntrusted | The sample server does not trust the LDS. Pass `--trust pki_lds/ApplCerts/own/certs/sample_lds_rsa.der` (or the certificate from `pki/ApplCerts/rejected/certs`) or use `--trust-all`. |
| Write returns Bad_WriteNotSupported | The Write carries a StatusCode or a timestamp and the Variable has no StatusWrite/TimestampWrite. Only `Static.AccessLevels.ReadWrite` behaves this way. |
| UserName login fails on a None Endpoint | By design. Use an encrypted Endpoint or `--allow-none-password`. |
| `Send failed with error No route to host` (PubSub) | No multicast route, see 9.3. |
| `Port 4840 is already in use by another server` | Another server listens on the port. The open62541 default config sets SO_REUSEPORT, so a second server would share the port silently and the clients would reach either one. Both programs check the port and exit. Stop the other server or choose another port with `--port`. For the LDS, adjust `--lds` of the sample server accordingly. |
| Client reports a host name mismatch | Connect with a name that is in the certificate, or add the name with `--dns-name` (the certificates are then recreated; exchange them again with the LDS and the clients). |

Known limitations:

- GDS PushManagement: ECC certificates cannot be pushed.
- Outside Linux, changes to the trust list folders take effect after a
  restart.
- The port check only covers IPv4 on localhost and is skipped on Windows.
- The history is kept in memory only.
- RBAC and LogObjects are experimental features of open62541.
- Features of pending pull requests are listed in 2.1.
- `Views/SampleView` exists, but open62541 rejects every Browse with a View
  (Bad_ViewIdUnknown).
