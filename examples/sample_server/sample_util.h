/* This work is licensed under a Creative Commons CCZero 1.0 Universal License.
 * See http://creativecommons.org/publicdomain/zero/1.0/ for more information. */

/* Helpers shared by the sample server and the sample LDS */

#ifndef SAMPLE_UTIL_H_
#define SAMPLE_UTIL_H_

#include <open62541/plugin/log.h>
#include <open62541/server.h>
#include <open62541/types.h>

#define SAMPLE_DI_NAMESPACE_URI "http://opcfoundation.org/UA/DI/"

/* Maximum number of --dns-name host names */
#define SAMPLE_MAX_DNS_NAMES 8

/* GDS PullManagement options (--gds-pull...) */
#define SAMPLE_GDS_PULL_DEFAULT_GROUP "ns=2;i=615" /* DefaultApplicationGroup */
typedef struct {
    const char *url;             /* CertificateManager (GDS) endpoint */
    const char *appId;           /* ApplicationId (GDS namespace indices) */
    const char *group;           /* Remote CertificateGroup, NULL = default */
    const char *username;        /* NULL = anonymous */
    const char *password;
    UA_Double interval;          /* Seconds between two cycles (min 10) */
} SampleGdsPull;

/* Add the GDS Pull driver for the DefaultApplicationGroup. The certificate and
 * key are the client identity at the GDS. Before UA_Server_run_startup. */
UA_StatusCode
sample_startGdsPull(UA_Server *server, const SampleGdsPull *options,
                    const char *pkiDir, const UA_ByteString *certificate,
                    const UA_ByteString *privateKey);

/* Create the directory and its parents. Existing directories are fine. */
void sample_makeDirs(const char *path);

/* The host name of the system, "localhost" if unknown */
const char * sample_systemHostname(void);

/* Parse trace|debug|info|warning|error|fatal */
UA_Boolean sample_parseLogLevel(const char *s, UA_LogLevel *level);

/* Is another server listening on the TCP port of localhost? The open62541
 * default config lets a second server bind a port that is already in use
 * (SO_REUSEPORT), so the programs check this before they start. */
UA_Boolean sample_portInUse(UA_UInt16 port);

/* Copy certificates into <pkiDir>/ApplCerts/trusted/certs, so that the
 * filestore trust list contains them when it is loaded */
void sample_installTrustedCertificates(const char *pkiDir, const char **files,
                                       size_t filesSize, const UA_Logger *logger);

/* Load the DI companion specification (OPC 10000-100) into the server. It gets
 * the next free namespace index. Does nothing if the library loads DI already
 * (UA_INFORMATION_MODEL_AUTOLOAD). Without the full namespace zero the DI
 * nodeset is not generated, then only a warning is logged. */
UA_StatusCode sample_loadDI(UA_Server *server);

/* Add opc.tcp://<name>:<port> for each of the names to the DiscoveryUrls of the
 * application. open62541 appends the URL of the listen socket (with the system
 * host name) at startup, so the names come first. */
void sample_addDiscoveryUrls(UA_ServerConfig *config, const char *const *names,
                             size_t namesSize, UA_UInt16 port);

#ifdef UA_ENABLE_ENCRYPTION
/* Load the certificate <pkiDir>/ApplCerts/own/certs/<name>.der and the key
 * <pkiDir>/ApplCerts/own/private/<name>.key. If they do not exist, do not fit
 * together, or the certificate does not match the ApplicationUri, or it lacks
 * one of the DNS names (hostname and dnsNames), create a self-signed
 * certificate and store it there. A certificate from a GDS (the replaced one
 * is kept as <name>.der.selfsigned) is kept without the DNS names, only a
 * warning is logged. The certificate has the SubjectAltNames URI:<applicationUri>,
 * DNS:<hostname>, DNS:<each dnsName>, DNS:localhost and IP:127.0.0.1. curve is
 * NULL for RSA (2048 bit) or the UA_CreateCertificate curve name
 * ("prime256v1", "ed25519", ...). */
UA_StatusCode
sample_loadOrCreateCertificate(const char *pkiDir, const char *name,
                               const char *curve, const char *applicationUri,
                               const char *applicationName, const char *hostname,
                               const char *const *dnsNames, size_t dnsNamesSize,
                               const UA_Logger *logger,
                               UA_ByteString *certificate, UA_ByteString *privateKey);

/* Store the certificate that a GDS pushes (UpdateCertificate and ApplyChanges)
 * for the RSA SecurityPolicies in <pkiDir>/ApplCerts/own/certs/<name>.der, so
 * that it is used again after a restart. A new private key (from UpdateCertificate
 * or from CreateSigningRequest with regeneratePrivateKey) is stored in
 * <pkiDir>/ApplCerts/own/private/<name>.key. The files that are replaced first
 * are kept with the suffix .selfsigned. Call after all SecurityPolicies are
 * added. */
void
sample_storePushedCertificates(UA_ServerConfig *config, const char *pkiDir,
                               const char *name);
#endif

#endif /* SAMPLE_UTIL_H_ */
