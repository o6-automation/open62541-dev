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

/**
 * Command Line
 * ^^^^^^^^^^^^
 * Both programs describe their options in a table. The same table parses the
 * command line and prints the --help text. */

typedef enum {
    SAMPLE_OPT_FLAG,     /* UA_Boolean, set to true */
    SAMPLE_OPT_STRING,   /* const char * */
    SAMPLE_OPT_UINT16,   /* UA_UInt16 */
    SAMPLE_OPT_UINT32,   /* UA_UInt32 */
    SAMPLE_OPT_DOUBLE,   /* UA_Double */
    SAMPLE_OPT_LIST,     /* const char *[max], count in *count */
    SAMPLE_OPT_LOGLEVEL  /* UA_LogLevel from trace|debug|info|warning|error|fatal */
} SampleOptionType;

typedef struct {
    const char *name;    /* "--port". NULL for a section header in the help. */
    const char *arg;     /* Name of the value in the help ("<port>") */
    SampleOptionType type;
    void *value;
    size_t *count;       /* SAMPLE_OPT_LIST only */
    size_t max;          /* SAMPLE_OPT_LIST only */
    const char *help;    /* Description, including the default */
} SampleOption;

#define SAMPLE_SECTION(title) {NULL, NULL, SAMPLE_OPT_FLAG, NULL, NULL, 0, title}
#define SAMPLE_OPTION(name, arg, type, value, help) {name, arg, type, value, NULL, 0, help}
#define SAMPLE_FLAG(name, value, help) {name, NULL, SAMPLE_OPT_FLAG, value, NULL, 0, help}
#define SAMPLE_LIST(name, arg, value, count, max, help) \
    {name, arg, SAMPLE_OPT_LIST, value, count, max, help}

/* Parse the command line into the option values. --help prints the options
 * and exits. Returns false for an unknown option or a missing value. */
UA_Boolean
sample_parseOptions(int argc, char **argv, const SampleOption *options,
                    size_t optionsSize);

/**
 * System Helpers
 * ^^^^^^^^^^^^^^ */

/* Create the directory and its parents. Existing directories are fine. */
void sample_makeDirs(const char *path);

/* The host name of the system, "localhost" if unknown */
const char * sample_systemHostname(void);

/* Is another server listening on the TCP port of localhost? The open62541
 * default config lets a second server bind a port that is already in use
 * (SO_REUSEPORT), and the clients would reach either one. The programs check
 * this before they start. Only IPv4 is checked, and not on Windows. */
UA_Boolean sample_portInUse(UA_UInt16 port);

/* Limits of the trust lists. An IOP collects certificates from many vendors,
 * the default of 64 KiB is too small. */
#define SAMPLE_MAX_TRUSTLIST_SIZE (4u * 1024u * 1024u)
#define SAMPLE_MAX_REJECTED_LIST_SIZE 1000u

/* The parameters for UA_CertificateGroup_Filestore and _Memorystore with these
 * limits. params is the storage of the returned map. */
UA_KeyValueMap sample_trustListLimits(UA_KeyValuePair params[2]);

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
/**
 * Application Certificates
 * ^^^^^^^^^^^^^^^^^^^^^^^^
 * The certificate is <pkiDir>/ApplCerts/own/certs/<name>.der, the private key
 * (unencrypted DER, mode 0600) <pkiDir>/ApplCerts/own/private/<name>.key.
 * A stored certificate is reused if it fits the key, contains the
 * ApplicationUri and all DNS names (hostname and dnsNames). Otherwise a new
 * self-signed certificate is created, valid for five years, with the subject
 * ``C=DE, O=open62541, CN=<applicationName> (<key type>)`` and the
 * SubjectAltNames URI:<applicationUri>, DNS:<hostname>, DNS:<each dnsName>,
 * DNS:localhost and IP:127.0.0.1. IPv4 addresses in hostname and dnsNames
 * become IP: entries. Delete the ``own`` folder to force new certificates.
 *
 * A certificate from a GDS (the replaced one is kept as <name>.der.selfsigned)
 * is kept also without the DNS names, only a warning is logged. curve is NULL
 * for RSA (2048 bit) or the UA_CreateCertificate curve name ("prime256v1",
 * "ed25519", ...). */
UA_StatusCode
sample_loadOrCreateCertificate(const char *pkiDir, const char *name,
                               const char *curve, const char *applicationUri,
                               const char *applicationName, const char *hostname,
                               const char *const *dnsNames, size_t dnsNamesSize,
                               const UA_Logger *logger,
                               UA_ByteString *certificate, UA_ByteString *privateKey);

/* Store the certificate that a GDS pushes (UpdateCertificate and ApplyChanges)
 * for the RSA SecurityPolicies in <pkiDir>/ApplCerts/own/certs/<name>.der, so
 * that it is used again after a restart. A new private key (from
 * UpdateCertificate or from CreateSigningRequest with regeneratePrivateKey)
 * is stored in <pkiDir>/ApplCerts/own/private/<name>.key. The files that are
 * replaced first are kept with the suffix .selfsigned. Call after all
 * SecurityPolicies are added. */
void
sample_storePushedCertificates(UA_ServerConfig *config, const char *pkiDir,
                               const char *name);
#endif

#endif /* SAMPLE_UTIL_H_ */
