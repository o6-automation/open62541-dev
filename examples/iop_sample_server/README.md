# Sample Server and LDS for Interoperability Testing

Two programs for OPC UA interoperability (IOP) testing:

- **`sample_server`** (port 4841): every SecurityPolicy including the ECC
  policies, GDS PushManagement, Role-Based Access Control, all built-in
  DataTypes as scalars, arrays and matrices, custom DataTypes, Methods,
  events, Alarms & Conditions, historical access, file transfer, PubSub and
  the DI companion specification.
- **`sample_lds`** (port 4840): a Local Discovery Server. The sample server
  registers there, and clients find it with FindServers.

The details of each feature are documented in the source next to the code
(the [address space table](#address-space) names the files). This file covers
the build, the first start and the operation.

## Quick Start

```sh
git submodule update --init --recursive
mkdir build && cd build
cmake -DUA_BUILD_EXAMPLES=ON -DUA_NAMESPACE_ZERO=FULL -DUA_ENABLE_ENCRYPTION=OPENSSL \
      -DUA_ENABLE_DRIVER_GDS_RECEIVER=ON -DUA_ENABLE_RBAC=ON \
      -DUA_ENABLE_PUBSUB_FILE_CONFIG=ON ..
make sample_server sample_lds

# Create the certificates (./pki and ./pki_lds)
./bin/examples/sample_server --create-certificates
./bin/examples/sample_lds --create-certificates

# Terminal 1: the LDS, trusting the sample server
./bin/examples/sample_lds --trust pki/ApplCerts/own/certs/sample_server_rsa.der

# Terminal 2: the sample server, trusting the LDS
./bin/examples/sample_server --trust pki_lds/ApplCerts/own/certs/sample_lds_rsa.der
```

The sample server registers at `opc.tcp://127.0.0.1:4840` at startup and then
every 60 seconds, so the order of the programs does not matter. It logs
`RegisterServer2 succeeded`. The registration is encrypted and each side
checks the certificate of the other; for a quick test start both programs with
`--trust-all` instead. Ctrl-C stops a program cleanly.

## Build

Both programs are regular examples (`UA_BUILD_EXAMPLES=ON`). The sample server
needs `UA_NAMESPACE_ZERO=FULL` and `UA_ENABLE_SUBSCRIPTIONS_EVENTS`, the LDS
builds in every configuration. All other features are optional. Missing
features are compiled out and reported in the log at startup and in
`SampleServer/Info/Features`.

| CMake option | Feature |
|--------------|---------|
| `UA_ENABLE_ENCRYPTION=OPENSSL` | All SecurityPolicies. mbedTLS (>= 3.0) lacks the AEAD, Curve25519 and Curve448 policies. Without encryption only None is offered. |
| `UA_ENABLE_DRIVER_GDS_RECEIVER` | GDS PushManagement |
| `UA_ENABLE_RBAC` | Role-Based Access Control (experimental in open62541) |
| `UA_ENABLE_PUBSUB`, `UA_ENABLE_PUBSUB_INFORMATIONMODEL` | PubSub (on by default) |
| `UA_ENABLE_PUBSUB_FILE_CONFIG` | `--pubsub-config` |
| `UA_ENABLE_MQTT` | `--mqtt-url` (mqtt-c submodule) |
| `UA_ENABLE_HISTORIZING`, `UA_ENABLE_DRIVER_FILE_TRANSFER` | Historical access, file transfer (on by default) |
| `UA_ENABLE_DRIVER_MDNS_MDNSD` / `_AVAHI` | `sample_lds --mdns` (mdnsd is on if the submodule exists) |

The DI nodeset is generated from `deps/ua-nodeset` with the full namespace
zero. On macOS add `-DOPENSSL_ROOT_DIR=$(brew --prefix openssl@3)`.

## Command Line

`--help` lists all options with their defaults. Common invocations:

```sh
sample_server --dns-name myhost.example.com   # FQDN in the certificates and DiscoveryUrls
sample_server --lds opc.tcp://otherhost:4840  # register at another LDS (any Part 12 LDS)
sample_server --no-lds --trust-all            # standalone, accept every client
sample_server --pubsub-url opc.udp://127.0.0.1:4850/ --pubsub-config pubsub.bin
sample_server --mqtt-url opc.mqtt://broker:1883
sample_lds --mdns                             # LDS-ME: announce over multicast DNS
```

## Certificates and Trust

All paths are relative to the working directory:

```
pki/                                      sample_server (--pki)
  ApplCerts/own/certs/sample_server_<type>.der   application certificates
  ApplCerts/own/private/sample_server_<type>.key private keys
  ApplCerts/trusted/{certs,crl}/          trusted clients and LDS
  ApplCerts/issuer/{certs,crl}/           CA certificates
  ApplCerts/rejected/certs/               rejected clients
  UserTokenCerts/                         the same for X509 user certificates
pki_lds/                                  sample_lds, the same layout
sample_files/                             file transfer root (--files)
```

The sample server has one certificate per key type (RSA and six ECC curves),
the LDS one RSA certificate. They are created at the first start and
recreated if they do not match the ApplicationUri or lack a `--hostname` or
`--dns-name`. A certificate pushed by a GDS is stored there as well and used
after a restart.

A rejected client certificate is copied to `ApplCerts/rejected/certs`. To
trust it, move it to `ApplCerts/trusted/certs` (Linux picks this up at
runtime, other platforms after a restart), pass it with `--trust <cert>`, or
push it with a GDS. `--trust-all` accepts every certificate.

## Users and Roles

| User | Password | Roles |
|------|----------|-------|
| (anonymous) | | Anonymous |
| `user1` / `user2` | `password` / `password1` | AuthenticatedUser |
| `admin` | `admin` | SecurityAdmin, ConfigureAdmin |
| `operator` | `operator` | Operator |
| `engineer` | `engineer` | Engineer |
| `supervisor` | `supervisor` | Supervisor |
| `observer` | `observer` | Observer |

X509 user certificates are accepted if they are trusted in `UserTokenCerts`.
UserName tokens need an encrypted channel unless `--allow-none-password` is
given. Only the nodes below `SampleServer/AccessControl` and the GDS
PushManagement are restricted; everything else is open to every Session.

## Address Space

The sample nodes are below `Objects/SampleServer` in namespace 2
(`http://open62541.org/SampleServer/`), with string NodeIds that follow the
browse path, for example `ns=2;s=Static.Scalar.Int32`. DI is namespace 3.

| Folder | Content | Code |
|--------|---------|------|
| `Info` | compiled features and the credentials | main.c |
| `Static` | every built-in DataType as scalar, array and matrix; structures, enumerations, custom DataTypes; AccessLevel variants | addressspace.c |
| `Dynamic` | changing values, simulation signals, values computed on read | addressspace.c |
| `DataAccess` | AnalogItem, DataItem and discrete Variables (Part 8) | addressspace.c |
| `References` | 20 nested Folders, 1000 Variables; `Views/SampleView` | addressspace.c |
| `Methods` | scalar, array, structure and any arguments, an asynchronous Method | methods.c |
| `Events`, `Alarms` | SampleEventType, GenerateEvents; LevelAlarm and OverflowAlarm of a tank | events.c |
| `History`, `FileTransfer`, `AccessControl` | historized Variables, the `--files` directory, nodes with RolePermissions | extras.c |
| `PubSub` | target Variables of the DataSetReader | pubsub.c |

## GDS PushManagement

- `Server/ServerConfiguration` with UpdateCertificate, CreateSigningRequest,
  GetRejectedList, ApplyChanges and the TrustLists of the default
  CertificateGroups, in both programs.
- Log in as `admin`/`admin` over an encrypted SecureChannel.
- Push the trust list and the certificate in separate transactions, each with
  ApplyChanges.
- Only RSA certificates can be pushed.
- Pushed certificates, keys and trust lists are stored in the PKI directory.

## PubSub

Without `--pubsub-config` the server creates a demo configuration: a UADP
connection on `opc.udp://224.0.0.22:4840/` (PublisherId 62541) with three
WriterGroups (simulation values and a heartbeat, all built-in types and
structures, arrays) and a DataSetReader that subscribes to the own messages
and writes into `SampleServer/PubSub/Subscribed`. `--pubsub-eth` and
`--mqtt-url` add Ethernet and MQTT (UADP and JSON) connections. The
configuration is visible in the `PublishSubscribe` Object and can be changed
at runtime. pubsub.c describes the components.
