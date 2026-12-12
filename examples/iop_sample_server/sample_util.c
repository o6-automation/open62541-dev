/* This work is licensed under a Creative Commons CCZero 1.0 Universal License.
 * See http://creativecommons.org/publicdomain/zero/1.0/ for more information. */

#include <open62541/plugin/create_certificate.h>
#include <open62541/plugin/certificategroup.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
# include <direct.h>
#else
# include <arpa/inet.h>
# include <netinet/in.h>
# include <sys/socket.h>
# include <fcntl.h>
# include <sys/stat.h>
# include <unistd.h>
#endif

#include "common.h"
#include "sample_util.h"

#ifdef UA_ENABLE_ENCRYPTION
/* Private keys are readable for the owner only. An existing file gets the mode
 * as well. */
static UA_StatusCode
writeKeyFile(const char *path, const UA_ByteString key) {
#ifndef _WIN32
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if(fd < 0)
        return UA_STATUSCODE_BADINTERNALERROR;
    UA_StatusCode res = (fchmod(fd, 0600) == 0) ?
        UA_STATUSCODE_GOOD : UA_STATUSCODE_BADINTERNALERROR;
    size_t done = 0;
    while(res == UA_STATUSCODE_GOOD && done < key.length) {
        ssize_t n = write(fd, &key.data[done], key.length - done);
        if(n <= 0)
            res = UA_STATUSCODE_BADINTERNALERROR;
        else
            done += (size_t)n;
    }
    close(fd);
    return res;
#else
    return writeFile(path, key);
#endif
}
#endif /* UA_ENABLE_ENCRYPTION */

#ifdef SAMPLE_ENABLE_DI
# include "open62541/namespace_di_generated.h"
#endif

void
sample_makeDirs(const char *path) {
    char buf[1024];
    size_t len = strlen(path);
    if(len == 0 || len >= sizeof(buf))
        return;
    memcpy(buf, path, len + 1);
    for(size_t i = 1; i <= len; i++) {
        if(buf[i] != '/' && buf[i] != '\\' && buf[i] != '\0')
            continue;
        char c = buf[i];
        buf[i] = '\0';
#ifdef _WIN32
        _mkdir(buf);
#else
        mkdir(buf, 0755);
#endif
        buf[i] = c;
    }
}

const char *
sample_systemHostname(void) {
    static char hostname[256];
#ifdef _WIN32
    const char *computerName = getenv("COMPUTERNAME");
    snprintf(hostname, sizeof(hostname), "%s", computerName ? computerName : "localhost");
#else
    if(gethostname(hostname, sizeof(hostname)) != 0)
        snprintf(hostname, sizeof(hostname), "localhost");
    hostname[sizeof(hostname) - 1] = '\0';
#endif
    return hostname;
}

/* Command Line */

static UA_Boolean
parseLogLevel(const char *s, UA_LogLevel *level) {
    static const struct {
        const char *name;
        UA_LogLevel level;
    } levels[] = {
        {"trace", UA_LOGLEVEL_TRACE}, {"debug", UA_LOGLEVEL_DEBUG},
        {"info", UA_LOGLEVEL_INFO}, {"warning", UA_LOGLEVEL_WARNING},
        {"error", UA_LOGLEVEL_ERROR}, {"fatal", UA_LOGLEVEL_FATAL}
    };
    for(size_t i = 0; i < sizeof(levels) / sizeof(levels[0]); i++) {
        if(strcmp(s, levels[i].name) == 0) {
            *level = levels[i].level;
            return true;
        }
    }
    return false;
}

#define SAMPLE_HELP_INDENT 30

static void
printUsage(const char *program, const SampleOption *options, size_t optionsSize) {
    printf("Usage: %s [options]\n", program);
    for(size_t i = 0; i < optionsSize; i++) {
        const SampleOption *o = &options[i];
        if(!o->name) {
            printf("\n%s:\n", o->help);
            continue;
        }
        int width = printf("  %s%s%s", o->name, o->arg ? " " : "", o->arg ? o->arg : "");
        if(width >= SAMPLE_HELP_INDENT) {
            printf("\n");
            width = 0;
        }
        printf("%*s", SAMPLE_HELP_INDENT - width, "");
        /* A line break in the help continues in the help column */
        for(const char *c = o->help; *c; c++) {
            putchar(*c);
            if(*c == '\n')
                printf("%*s", SAMPLE_HELP_INDENT, "");
        }
        putchar('\n');
    }
    printf("\n  --help%*sShow this help\n", SAMPLE_HELP_INDENT - 8, "");
}

static UA_Boolean
parseNumber(const char *value, UA_Double max, UA_Double *out) {
    char *end = NULL;
    *out = strtod(value, &end);
    return end != value && *end == '\0' && *out >= 0.0 && *out <= max;
}

UA_Boolean
sample_parseOptions(int argc, char **argv, const SampleOption *options,
                    size_t optionsSize) {
    for(int i = 1; i < argc; i++) {
        const char *arg = argv[i];
        if(strcmp(arg, "--help") == 0 || strcmp(arg, "-h") == 0) {
            printUsage(argv[0], options, optionsSize);
            exit(EXIT_SUCCESS);
        }
        const SampleOption *o = NULL;
        for(size_t j = 0; j < optionsSize && !o; j++) {
            if(options[j].name && strcmp(options[j].name, arg) == 0)
                o = &options[j];
        }
        if(!o) {
            fprintf(stderr, "Unknown option %s (see --help)\n", arg);
            return false;
        }
        if(o->type == SAMPLE_OPT_FLAG) {
            *(UA_Boolean*)o->value = true;
            continue;
        }
        if(i + 1 == argc) {
            fprintf(stderr, "%s needs a value (see --help)\n", arg);
            return false;
        }
        const char *value = argv[++i];
        UA_Double number = 0.0;
        UA_Boolean valid = true;
        switch(o->type) {
        case SAMPLE_OPT_STRING:
            *(const char**)o->value = value;
            break;
        case SAMPLE_OPT_UINT16:
            valid = parseNumber(value, UA_UINT16_MAX, &number);
            if(valid)
                *(UA_UInt16*)o->value = (UA_UInt16)number;
            break;
        case SAMPLE_OPT_UINT32:
            valid = parseNumber(value, UA_UINT32_MAX, &number);
            if(valid)
                *(UA_UInt32*)o->value = (UA_UInt32)number;
            break;
        case SAMPLE_OPT_DOUBLE:
            valid = parseNumber(value, 1e12, (UA_Double*)o->value);
            break;
        case SAMPLE_OPT_LIST:
            if(*o->count == o->max) {
                fprintf(stderr, "%s can be given at most %u times\n", arg,
                        (unsigned)o->max);
                return false;
            }
            ((const char**)o->value)[(*o->count)++] = value;
            break;
        case SAMPLE_OPT_LOGLEVEL:
            valid = parseLogLevel(value, (UA_LogLevel*)o->value);
            break;
        default:
            break;
        }
        if(!valid) {
            fprintf(stderr, "Invalid value for %s: %s\n", arg, value);
            return false;
        }
    }
    return true;
}

UA_Boolean
sample_portInUse(UA_UInt16 port) {
#ifdef _WIN32
    (void)port; /* Winsock is not initialized before the server starts */
    return false;
#else
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if(fd < 0)
        return false;
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    UA_Boolean inUse = (connect(fd, (struct sockaddr*)&addr, sizeof(addr)) == 0);
    close(fd);
    return inUse;
#endif
}

UA_KeyValueMap
sample_trustListLimits(UA_KeyValuePair params[2]) {
    static UA_UInt32 maxSize = SAMPLE_MAX_TRUSTLIST_SIZE;
    static UA_UInt32 maxRejected = SAMPLE_MAX_REJECTED_LIST_SIZE;
    params[0].key = UA_QUALIFIEDNAME(0, "max-trust-listsize");
    UA_Variant_setScalar(&params[0].value, &maxSize, &UA_TYPES[UA_TYPES_UINT32]);
    params[1].key = UA_QUALIFIEDNAME(0, "max-rejected-listsize");
    UA_Variant_setScalar(&params[1].value, &maxRejected, &UA_TYPES[UA_TYPES_UINT32]);
    UA_KeyValueMap map = {2, params};
    return map;
}

void
sample_installTrustedCertificates(const char *pkiDir, const char **files,
                                  size_t filesSize, const UA_Logger *logger) {
    if(filesSize == 0)
        return;
    char dir[1024];
    snprintf(dir, sizeof(dir), "%s/ApplCerts/trusted/certs", pkiDir);
    sample_makeDirs(dir);
    for(size_t i = 0; i < filesSize; i++) {
        UA_ByteString cert = loadFile(files[i]);
        if(cert.length == 0) {
            UA_LOG_WARNING(logger, UA_LOGCATEGORY_APPLICATION,
                           "Could not read the certificate %s", files[i]);
            continue;
        }
        /* The file name without the directory (also with Windows paths) */
        const char *base = files[i];
        for(const char *c = files[i]; *c; c++) {
            if(*c == '/' || *c == '\\' || *c == ':')
                base = c + 1;
        }
        char path[1200];
        snprintf(path, sizeof(path), "%s/%s", dir, base);
        if(writeFile(path, cert) == UA_STATUSCODE_GOOD)
            UA_LOG_INFO(logger, UA_LOGCATEGORY_APPLICATION, "Trusting %s", files[i]);
        else
            UA_LOG_WARNING(logger, UA_LOGCATEGORY_APPLICATION,
                           "Could not copy %s to %s", files[i], path);
        UA_ByteString_clear(&cert);
    }
}

UA_StatusCode
sample_loadDI(UA_Server *server) {
    const UA_Logger *logger = UA_Server_getConfig(server)->logging;
    const UA_String uri = UA_STRING_STATIC(SAMPLE_DI_NAMESPACE_URI);
    UA_UInt16 index = 0;
    if(UA_Server_getNamespaceByName(server, uri, &index) != UA_STATUSCODE_GOOD) {
#ifdef SAMPLE_ENABLE_DI
        UA_StatusCode res = namespace_di_generated(server, true);
        if(res != UA_STATUSCODE_GOOD)
            return res;
        UA_Server_getNamespaceByName(server, uri, &index);
#else
        UA_LOG_WARNING(logger, UA_LOGCATEGORY_APPLICATION,
                       "Built without the DI nodeset (needs UA_NAMESPACE_ZERO=FULL)");
        return UA_STATUSCODE_GOOD;
#endif
    }
    UA_LOG_INFO(logger, UA_LOGCATEGORY_APPLICATION,
                "DI companion specification loaded (namespace %u: %s)",
                (unsigned)index, SAMPLE_DI_NAMESPACE_URI);
    return UA_STATUSCODE_GOOD;
}

void
sample_addDiscoveryUrls(UA_ServerConfig *config, const char *const *names,
                        size_t namesSize, UA_UInt16 port) {
    UA_ApplicationDescription *ad = &config->applicationDescription;
    for(size_t i = 0; i < namesSize; i++) {
        char url[300];
        snprintf(url, sizeof(url), "opc.tcp://%s:%u", names[i], (unsigned)port);
        UA_String s = UA_STRING(url);
        UA_Array_appendCopy((void**)&ad->discoveryUrls, &ad->discoveryUrlsSize,
                            &s, &UA_TYPES[UA_TYPES_STRING]);
    }
}

#ifdef UA_ENABLE_ENCRYPTION

/* An IPv4 address goes into an iPAddress SubjectAltName, every other name
 * into a dNSName. The mbedTLS backend supports only IPv4 in iPAddress. */
static UA_Boolean
parseIPv4(const char *name, UA_Byte ip[4]) {
    unsigned a, b, c, d;
    char tail;
    if(sscanf(name, "%3u.%3u.%3u.%3u%c", &a, &b, &c, &d, &tail) != 4 ||
       a > 255 || b > 255 || c > 255 || d > 255)
        return false;
    ip[0] = (UA_Byte)a;
    ip[1] = (UA_Byte)b;
    ip[2] = (UA_Byte)c;
    ip[3] = (UA_Byte)d;
    return true;
}

static UA_Boolean
containsBytes(const UA_ByteString *cert, const UA_Byte *bytes, size_t length) {
    for(size_t i = 0; i + length <= cert->length; i++) {
        if(memcmp(&cert->data[i], bytes, length) == 0)
            return true;
    }
    return false;
}

/* Does the DER certificate contain the host name? A dNSName of the
 * SubjectAltName extension is encoded as [2] IA5String: 0x82, the length and
 * the characters. An iPAddress is [7] OCTET STRING: 0x87, 0x04 and the four
 * bytes of an IPv4 address. */
static UA_Boolean
certHasHostName(const UA_ByteString *cert, const char *name) {
    UA_Byte ip[6] = {0x87, 0x04};
    if(parseIPv4(name, &ip[2]))
        return containsBytes(cert, ip, sizeof(ip));
    size_t len = strlen(name);
    if(len == 0 || len > 255)
        return false;
    UA_Byte prefix[3];
    size_t prefixLen = 0;
    prefix[prefixLen++] = 0x82;
    if(len >= 128)
        prefix[prefixLen++] = 0x81; /* long form, one length byte */
    prefix[prefixLen++] = (UA_Byte)len;
    for(size_t i = 0; i + prefixLen + len <= cert->length; i++) {
        if(memcmp(&cert->data[i], prefix, prefixLen) == 0 &&
           memcmp(&cert->data[i + prefixLen], name, len) == 0)
            return true;
    }
    return false;
}

static UA_StatusCode
createCertificate(const char *name, const char *curve, const char *applicationUri,
                  const char *applicationName, const char *hostname,
                  const char *const *dnsNames, size_t dnsNamesSize,
                  const UA_Logger *logger, UA_ByteString *certificate,
                  UA_ByteString *privateKey) {
    /* The key type is the last part of the file name ("sample_server_rsa") */
    const char *keyType = strrchr(name, '_');
    keyType = keyType ? keyType + 1 : name;
    char cn[256];
    snprintf(cn, sizeof(cn), "CN=%s (%s)", applicationName, keyType);
    UA_String subject[3] = {UA_STRING_STATIC("C=DE"),
                            UA_STRING_STATIC("O=open62541"), UA_STRING(cn)};

    /* URI, the host name, the additional DNS names, localhost and 127.0.0.1 */
    char uri[512], dns[1 + SAMPLE_MAX_DNS_NAMES][300];
    UA_String subjectAltName[4 + SAMPLE_MAX_DNS_NAMES];
    size_t sanSize = 0;
    snprintf(uri, sizeof(uri), "URI:%s", applicationUri);
    subjectAltName[sanSize++] = UA_STRING(uri);
    if(dnsNamesSize > SAMPLE_MAX_DNS_NAMES)
        dnsNamesSize = SAMPLE_MAX_DNS_NAMES;
    for(size_t i = 0; i <= dnsNamesSize; i++) {
        const char *host = (i == 0) ? hostname : dnsNames[i - 1];
        if(strcmp(host, "localhost") == 0 || strcmp(host, "127.0.0.1") == 0 ||
           (i > 0 && strcmp(host, hostname) == 0))
            continue;
        UA_Byte ip[4];
        snprintf(dns[i], sizeof(dns[i]), "%s:%s", parseIPv4(host, ip) ? "IP" : "DNS", host);
        subjectAltName[sanSize++] = UA_STRING(dns[i]);
    }
    char localhostDns[] = "DNS:localhost", localhostIp[] = "IP:127.0.0.1";
    subjectAltName[sanSize++] = UA_STRING(localhostDns);
    subjectAltName[sanSize++] = UA_STRING(localhostIp);

    UA_KeyValueMap *params = UA_KeyValueMap_new();
    if(!params)
        return UA_STATUSCODE_BADOUTOFMEMORY;
    UA_UInt16 expiresInDays = 5 * 365;
    UA_KeyValueMap_setScalar(params, UA_QUALIFIEDNAME(0, "expires-in-days"),
                             &expiresInDays, &UA_TYPES[UA_TYPES_UINT16]);
    if(curve) {
        UA_String keyType = UA_STRING_STATIC("EC");
        UA_String curveName = UA_STRING((char*)(uintptr_t)curve);
        UA_KeyValueMap_setScalar(params, UA_QUALIFIEDNAME(0, "key-type"),
                                 &keyType, &UA_TYPES[UA_TYPES_STRING]);
        UA_KeyValueMap_setScalar(params, UA_QUALIFIEDNAME(0, "ecc-curve"),
                                 &curveName, &UA_TYPES[UA_TYPES_STRING]);
    } else {
        /* 2048 bit fit both the RsaMin and the RsaSha256 certificate type */
        UA_UInt16 keySize = 2048;
        UA_KeyValueMap_setScalar(params, UA_QUALIFIEDNAME(0, "key-size-bits"),
                                 &keySize, &UA_TYPES[UA_TYPES_UINT16]);
    }

    UA_StatusCode res =
        UA_CreateCertificate(logger, subject, 3, subjectAltName, sanSize,
                             UA_CERTIFICATEFORMAT_DER, params,
                             privateKey, certificate);
    UA_KeyValueMap_delete(params);
    return res;
}

UA_StatusCode
sample_loadOrCreateCertificate(const char *pkiDir, const char *name,
                               const char *curve, const char *applicationUri,
                               const char *applicationName, const char *hostname,
                               const char *const *dnsNames, size_t dnsNamesSize,
                               const UA_Logger *logger,
                               UA_ByteString *certificate, UA_ByteString *privateKey) {
    char certPath[1024], keyPath[1024];
    snprintf(certPath, sizeof(certPath), "%s/ApplCerts/own/certs/%s.der", pkiDir, name);
    snprintf(keyPath, sizeof(keyPath), "%s/ApplCerts/own/private/%s.key", pkiDir, name);

    /* Reuse the stored certificate if it matches the ApplicationUri and has
     * all DNS names */
    *certificate = loadFile(certPath);
    *privateKey = loadFile(keyPath);
    if(certificate->length > 0 && privateKey->length > 0) {
        UA_String appUri = UA_STRING((char*)(uintptr_t)applicationUri);
        char backupPath[1100];
        snprintf(backupPath, sizeof(backupPath), "%s.selfsigned", certPath);
        UA_ByteString backup = loadFile(backupPath);
        const UA_Boolean fromGds = (backup.length > 0);
        UA_ByteString_clear(&backup);
        if(UA_CertificateUtils_checkKeyPair(certificate, privateKey) !=
           UA_STATUSCODE_GOOD) {
            UA_LOG_WARNING(logger, UA_LOGCATEGORY_APPLICATION,
                           "The stored certificate %s does not fit the private "
                           "key %s. Creating a new one.", certPath, keyPath);
        } else if(UA_CertificateUtils_verifyApplicationUri(certificate, &appUri) !=
           UA_STATUSCODE_GOOD) {
            UA_LOG_WARNING(logger, UA_LOGCATEGORY_APPLICATION,
                           "The stored certificate %s does not match the "
                           "ApplicationUri %s. Creating a new one.",
                           certPath, applicationUri);
        } else {
            const char *missing = NULL;
            for(size_t i = 0; i <= dnsNamesSize && !missing; i++) {
                const char *host = (i == 0) ? hostname : dnsNames[i - 1];
                if(!certHasHostName(certificate, host))
                    missing = host;
            }
            if(!missing)
                return UA_STATUSCODE_GOOD;
            if(fromGds) {
                UA_LOG_WARNING(logger, UA_LOGCATEGORY_APPLICATION,
                               "The certificate %s from the GDS has no DNS name "
                               "%s. It is used anyway.", certPath, missing);
                return UA_STATUSCODE_GOOD;
            }
            UA_LOG_WARNING(logger, UA_LOGCATEGORY_APPLICATION,
                           "The stored certificate %s has no DNS name %s. "
                           "Creating a new one.", certPath, missing);
        }
    }
    UA_ByteString_clear(certificate);
    UA_ByteString_clear(privateKey);

    UA_StatusCode res = createCertificate(name, curve, applicationUri, applicationName,
                                          hostname, dnsNames, dnsNamesSize, logger,
                                          certificate, privateKey);
    if(res != UA_STATUSCODE_GOOD)
        return res;

    /* Store the certificate for the next start. The backups of a GDS push
     * mark a certificate from a GDS, so they are removed. */
    char backupPath[1100];
    snprintf(backupPath, sizeof(backupPath), "%s.selfsigned", certPath);
    remove(backupPath);
    snprintf(backupPath, sizeof(backupPath), "%s.selfsigned", keyPath);
    remove(backupPath);
    char dir[1024];
    snprintf(dir, sizeof(dir), "%s/ApplCerts/own/certs", pkiDir);
    sample_makeDirs(dir);
    snprintf(dir, sizeof(dir), "%s/ApplCerts/own/private", pkiDir);
    sample_makeDirs(dir);
    if(writeFile(certPath, *certificate) != UA_STATUSCODE_GOOD ||
       writeKeyFile(keyPath, *privateKey) != UA_STATUSCODE_GOOD) {
        UA_LOG_WARNING(logger, UA_LOGCATEGORY_APPLICATION,
                       "Could not store the certificate in %s", pkiDir);
        return UA_STATUSCODE_GOOD;
    }
    UA_LOG_INFO(logger, UA_LOGCATEGORY_APPLICATION,
                "Created the application certificate %s", certPath);
    return UA_STATUSCODE_GOOD;
}

/* Certificates pushed by a GDS
 * ----------------------------
 * The GDS Receiver passes the new certificate to updateCertificate of every
 * SecurityPolicy with the certificate type. The
 * functions of the RSA policies are wrapped to store the certificate (and a
 * new key) in the PKI directory. All RSA policies share one certificate, so a
 * new one is also given to every other policy that still uses the replaced
 * certificate: the RSA policies of the other certificate type (RsaMin for
 * Basic128Rsa15/Basic256 when RsaSha256 was updated and the other way round)
 * and SecurityPolicy#None, as after a restart.
 * A key created for CreateSigningRequest with regeneratePrivateKey is only
 * known to the policies, so it is kept until the certificate arrives. */

#define SAMPLE_MAX_PUSH_POLICIES 16

typedef UA_StatusCode
(*UpdateCertificateFunc)(UA_SecurityPolicy *policy, const UA_ByteString certificate,
                         const UA_ByteString privateKey);
typedef UA_StatusCode
(*CreateSigningRequestFunc)(UA_SecurityPolicy *policy, const UA_String *subjectName,
                            const UA_ByteString *nonce, const UA_KeyValueMap *params,
                            UA_ByteString *csr, UA_ByteString *newPrivateKey);

static struct {
    char certPath[1024];
    char keyPath[1024];
    const UA_Logger *logger;
    /* The policy array of the config. The server takes over the config struct
     * but keeps the array. */
    UA_SecurityPolicy *allPolicies;
    size_t allPoliciesSize;
    UA_ByteString regeneratedKey;
    size_t policiesSize;
    struct {
        UA_SecurityPolicy *policy;
        UpdateCertificateFunc updateCertificate;
        CreateSigningRequestFunc createSigningRequest;
    } policies[SAMPLE_MAX_PUSH_POLICIES];
} pushStore;

static size_t
findPushPolicy(const UA_SecurityPolicy *policy) {
    size_t i = 0;
    for(; i < pushStore.policiesSize; i++) {
        if(pushStore.policies[i].policy == policy)
            break;
    }
    return i;
}

/* Write the file if the content differs. The first replaced content is kept
 * as <path>.selfsigned. */
static UA_StatusCode
storeFile(const char *path, const UA_ByteString data, UA_Boolean secret,
          UA_Boolean *written) {
    *written = false;
    UA_ByteString old = loadFile(path);
    if(UA_ByteString_equal(&old, &data)) {
        UA_ByteString_memZero(&old);
        UA_ByteString_clear(&old);
        return UA_STATUSCODE_GOOD;
    }
    if(old.length > 0) {
        char backupPath[1100];
        snprintf(backupPath, sizeof(backupPath), "%s.selfsigned", path);
        UA_ByteString backup = loadFile(backupPath);
        if(backup.length == 0)
            (secret ? writeKeyFile : writeFile)(backupPath, old);
        UA_ByteString_memZero(&backup);
        UA_ByteString_clear(&backup);
    }
    UA_ByteString_memZero(&old);
    UA_ByteString_clear(&old);
    *written = true;
    return (secret ? writeKeyFile : writeFile)(path, data);
}

static UA_StatusCode
pushUpdateCertificate(UA_SecurityPolicy *policy, const UA_ByteString certificate,
                      const UA_ByteString privateKey) {
    size_t i = findPushPolicy(policy);
    if(i == pushStore.policiesSize)
        return UA_STATUSCODE_BADINTERNALERROR;
    UA_ByteString oldCertificate = UA_BYTESTRING_NULL;
    UA_StatusCode res = UA_ByteString_copy(&policy->localCertificate, &oldCertificate);
    if(res != UA_STATUSCODE_GOOD)
        return res;
    res = pushStore.policies[i].updateCertificate(policy, certificate, privateKey);
    if(res != UA_STATUSCODE_GOOD) {
        UA_ByteString_clear(&oldCertificate);
        return res;
    }

    /* The key of the certificate: from UpdateCertificate, created for the
     * CreateSigningRequest, or the stored one */
    const UA_ByteString *key = NULL;
    if(privateKey.length > 0)
        key = &privateKey;
    else if(pushStore.regeneratedKey.length > 0 &&
            UA_CertificateUtils_checkKeyPair(&certificate, &pushStore.regeneratedKey) ==
            UA_STATUSCODE_GOOD)
        key = &pushStore.regeneratedKey;
    if(!key) {
        UA_ByteString stored = loadFile(pushStore.keyPath);
        UA_StatusCode fits = UA_CertificateUtils_checkKeyPair(&certificate, &stored);
        UA_ByteString_memZero(&stored);
        UA_ByteString_clear(&stored);
        if(fits != UA_STATUSCODE_GOOD) {
            UA_LOG_WARNING(pushStore.logger, UA_LOGCATEGORY_APPLICATION,
                           "The pushed certificate does not fit the key %s. "
                           "It is used until the next restart only.",
                           pushStore.keyPath);
            UA_ByteString_clear(&oldCertificate);
            return UA_STATUSCODE_GOOD;
        }
    }

    /* The other policies that still use the replaced certificate. For the
     * wrapped policies the original functions are called, so this does not
     * recurse. */
    if(!UA_ByteString_equal(&oldCertificate, &certificate)) {
        const UA_ByteString otherKey =
            (key && key != &pushStore.regeneratedKey) ? privateKey :
            (key ? *key : UA_BYTESTRING_NULL);
        for(size_t j = 0; j < pushStore.allPoliciesSize; j++) {
            UA_SecurityPolicy *other = &pushStore.allPolicies[j];
            if(other == policy || !other->updateCertificate ||
               !UA_ByteString_equal(&other->localCertificate, &oldCertificate))
                continue;
            size_t w = findPushPolicy(other);
            UA_StatusCode r = (w < pushStore.policiesSize) ?
                pushStore.policies[w].updateCertificate(other, certificate, otherKey) :
                other->updateCertificate(other, certificate, otherKey);
            if(r == UA_STATUSCODE_GOOD)
                UA_LOG_INFO(pushStore.logger, UA_LOGCATEGORY_APPLICATION,
                            "The new certificate is also used for %S",
                            other->policyUri);
            else
                UA_LOG_WARNING(pushStore.logger, UA_LOGCATEGORY_APPLICATION,
                               "The new certificate could not be set for %S: %s",
                               other->policyUri, UA_StatusCode_name(r));
        }
    }
    UA_ByteString_clear(&oldCertificate);

    /* Every RSA policy gets the certificate, the files are written once */
    UA_Boolean certWritten = false, keyWritten = false;
    UA_StatusCode stored = UA_STATUSCODE_GOOD;
    if(key)
        stored = storeFile(pushStore.keyPath, *key, true, &keyWritten);
    if(stored == UA_STATUSCODE_GOOD)
        stored = storeFile(pushStore.certPath, certificate, false, &certWritten);
    if(stored != UA_STATUSCODE_GOOD)
        UA_LOG_WARNING(pushStore.logger, UA_LOGCATEGORY_APPLICATION,
                       "Could not store the pushed certificate in %s: %s",
                       pushStore.certPath, UA_StatusCode_name(stored));
    else if(certWritten || keyWritten)
        UA_LOG_INFO(pushStore.logger, UA_LOGCATEGORY_APPLICATION,
                    "Stored the pushed certificate in %s%s", pushStore.certPath,
                    keyWritten ? " with a new private key" : "");
    if(key == &pushStore.regeneratedKey) {
        UA_ByteString_memZero(&pushStore.regeneratedKey);
        UA_ByteString_clear(&pushStore.regeneratedKey);
    }
    return UA_STATUSCODE_GOOD;
}

static UA_StatusCode
pushCreateSigningRequest(UA_SecurityPolicy *policy, const UA_String *subjectName,
                         const UA_ByteString *nonce, const UA_KeyValueMap *params,
                         UA_ByteString *csr, UA_ByteString *newPrivateKey) {
    size_t i = findPushPolicy(policy);
    if(i == pushStore.policiesSize)
        return UA_STATUSCODE_BADINTERNALERROR;
    UA_StatusCode res = pushStore.policies[i].createSigningRequest(
        policy, subjectName, nonce, params, csr, newPrivateKey);
    if(res == UA_STATUSCODE_GOOD && newPrivateKey && newPrivateKey->length > 0 &&
       !UA_ByteString_equal(newPrivateKey, &pushStore.regeneratedKey)) {
        UA_ByteString_memZero(&pushStore.regeneratedKey);
        UA_ByteString_clear(&pushStore.regeneratedKey);
        UA_ByteString_copy(newPrivateKey, &pushStore.regeneratedKey);
    }
    return res;
}

void
sample_storePushedCertificates(UA_ServerConfig *config, const char *pkiDir,
                               const char *name) {
    snprintf(pushStore.certPath, sizeof(pushStore.certPath),
             "%s/ApplCerts/own/certs/%s.der", pkiDir, name);
    snprintf(pushStore.keyPath, sizeof(pushStore.keyPath),
             "%s/ApplCerts/own/private/%s.key", pkiDir, name);
    pushStore.logger = config->logging;
    pushStore.allPolicies = config->securityPolicies;
    pushStore.allPoliciesSize = config->securityPoliciesSize;
    UA_NodeId rsaMin = UA_NS0ID(RSAMINAPPLICATIONCERTIFICATETYPE);
    UA_NodeId rsaSha256 = UA_NS0ID(RSASHA256APPLICATIONCERTIFICATETYPE);
    for(size_t i = 0; i < config->securityPoliciesSize; i++) {
        UA_SecurityPolicy *sp = &config->securityPolicies[i];
        if(!UA_NodeId_equal(&sp->certificateTypeId, &rsaMin) &&
           !UA_NodeId_equal(&sp->certificateTypeId, &rsaSha256))
            continue;
        if(!sp->updateCertificate || !sp->createSigningRequest ||
           findPushPolicy(sp) < pushStore.policiesSize ||
           pushStore.policiesSize == SAMPLE_MAX_PUSH_POLICIES)
            continue;
        size_t n = pushStore.policiesSize++;
        pushStore.policies[n].policy = sp;
        pushStore.policies[n].updateCertificate = sp->updateCertificate;
        pushStore.policies[n].createSigningRequest = sp->createSigningRequest;
        sp->updateCertificate = pushUpdateCertificate;
        sp->createSigningRequest = pushCreateSigningRequest;
    }
}

#endif /* UA_ENABLE_ENCRYPTION */
