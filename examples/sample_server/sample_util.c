/* This work is licensed under a Creative Commons CCZero 1.0 Universal License.
 * See http://creativecommons.org/publicdomain/zero/1.0/ for more information. */

#include <open62541/plugin/create_certificate.h>
#include <open62541/plugin/certificategroup.h>

#include <stdio.h>
#include <string.h>

#ifdef _WIN32
# include <direct.h>
# include <stdlib.h>
#else
# include <arpa/inet.h>
# include <netinet/in.h>
# include <sys/socket.h>
# include <fcntl.h>
# include <sys/stat.h>
# include <unistd.h>
#endif

#ifdef UA_ENABLE_DRIVER_GDS_PULL
# include <open62541/driver/gds_pull.h>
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

UA_Boolean
sample_parseLogLevel(const char *s, UA_LogLevel *level) {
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
        const char *base = strrchr(files[i], '/');
        base = base ? base + 1 : files[i];
        char path[1200];
        snprintf(path, sizeof(path), "%s/%s", dir, base);
        if(writeFile(path, cert) == UA_STATUSCODE_GOOD)
            UA_LOG_INFO(logger, UA_LOGCATEGORY_APPLICATION, "Trusting %s", files[i]);
        UA_ByteString_clear(&cert);
    }
}

UA_StatusCode
sample_loadDI(UA_Server *server) {
    const UA_Logger *logger = UA_Server_getConfig(server)->logging;
    const UA_String uri = UA_STRING_STATIC(SAMPLE_DI_NAMESPACE_URI);
    size_t index = 0;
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

/* Does the DER certificate contain the DNS name? A dNSName of the
 * SubjectAltName extension is encoded as [2] IA5String: 0x82, the length and
 * the characters. */
static UA_Boolean
certHasDnsName(const UA_ByteString *cert, const char *name) {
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
        if(strcmp(host, "localhost") == 0 || (i > 0 && strcmp(host, hostname) == 0))
            continue;
        snprintf(dns[i], sizeof(dns[i]), "DNS:%s", host);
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
                if(!certHasDnsName(certificate, host))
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

    /* Store the certificate for the next start */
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
 * The GDS Receiver and the GDS Pull driver pass the new certificate to
 * updateCertificate of every SecurityPolicy with the certificate type. The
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

/* GDS PullManagement
 * ------------------
 * The GDS Pull driver connects to the CertificateManager (GDS) in every cycle
 * as a client with the RSA application certificate. It requests a certificate
 * for the DefaultApplicationGroup (also if the current one is self-signed and
 * the GDS reports no update) and adds the TrustList of the GDS to the local
 * one. Open signing requests are kept in <pki>/gds_pull_pending.txt for the
 * next start. */

#if defined(UA_ENABLE_DRIVER_GDS_PULL) && defined(UA_ENABLE_ENCRYPTION)

#define SAMPLE_MAX_PENDING 16

typedef struct {
    UA_NodeId requestId;
    UA_NodeId groupId;
    UA_NodeId typeId;
} SamplePendingRequest;

static SamplePendingRequest pending[SAMPLE_MAX_PENDING];
static size_t pendingSize;

static const char *pullPkiDir;
static const UA_Logger *pullLogger;

static void
pendingPath(char *path, size_t size) {
    snprintf(path, size, "%s/gds_pull_pending.txt", pullPkiDir);
}

/* One request per line: <RequestId> <CertificateGroupId> <CertificateTypeId> */
static void
savePending(void) {
    char path[1024];
    pendingPath(path, sizeof(path));
    FILE *f = fopen(path, "w");
    if(!f)
        return;
    for(size_t i = 0; i < pendingSize; i++) {
        UA_String ids[3] = {UA_STRING_NULL, UA_STRING_NULL, UA_STRING_NULL};
        UA_NodeId_print(&pending[i].requestId, &ids[0]);
        UA_NodeId_print(&pending[i].groupId, &ids[1]);
        UA_NodeId_print(&pending[i].typeId, &ids[2]);
        fprintf(f, "%.*s %.*s %.*s\n", (int)ids[0].length, (char*)ids[0].data,
                (int)ids[1].length, (char*)ids[1].data,
                (int)ids[2].length, (char*)ids[2].data);
        for(size_t j = 0; j < 3; j++)
            UA_String_clear(&ids[j]);
    }
    fclose(f);
}

static void
loadPending(void) {
    char path[1024];
    pendingPath(path, sizeof(path));
    FILE *f = fopen(path, "r");
    if(!f)
        return;
    char a[256], b[256], c[256];
    while(pendingSize < SAMPLE_MAX_PENDING &&
          fscanf(f, "%255s %255s %255s", a, b, c) == 3) {
        SamplePendingRequest *r = &pending[pendingSize];
        if(UA_NodeId_parse(&r->requestId, UA_STRING(a)) != UA_STATUSCODE_GOOD ||
           UA_NodeId_parse(&r->groupId, UA_STRING(b)) != UA_STATUSCODE_GOOD ||
           UA_NodeId_parse(&r->typeId, UA_STRING(c)) != UA_STATUSCODE_GOOD) {
            UA_NodeId_clear(&r->requestId);
            UA_NodeId_clear(&r->groupId);
            UA_NodeId_clear(&r->typeId);
            continue;
        }
        pendingSize++;
    }
    fclose(f);
}

static const UA_Variant *
payloadValue(const UA_KeyValueMap payload, const char *key) {
    return UA_KeyValueMap_get(&payload, UA_QUALIFIEDNAME(0, (char*)(uintptr_t)key));
}

static const char *pullNotificationNames[] = {
    "cycle started", "cycle finished", "request added", "request failed",
    "request dropped", "request finished", "certificate installed",
    "certificate installation failed", "trust list updated", "trust list failed"};

static void
gdsPullNotification(UA_GDSPullRequester *pull, void *context,
                    UA_GDSPullRequesterNotification type,
                    const UA_KeyValueMap payload) {
    const UA_Logger *logger = pullLogger;
    if(type != UA_GDSPULL_CYCLE_STARTED && type != UA_GDSPULL_CYCLE_FINISHED) {
        const UA_Variant *status = payloadValue(payload, "status-code");
        UA_StatusCode code = UA_STATUSCODE_GOOD;
        if(status && UA_Variant_hasScalarType(status, &UA_TYPES[UA_TYPES_STATUSCODE]))
            code = *(UA_StatusCode*)status->data;
        UA_LOG_INFO(logger, UA_LOGCATEGORY_APPLICATION, "GDS Pull: %s (%s)",
                    pullNotificationNames[type], UA_StatusCode_name(code));
    }

    if(type != UA_GDSPULL_REQUEST_ADDED && type != UA_GDSPULL_REQUEST_DROPPED &&
       type != UA_GDSPULL_REQUEST_FINISHED)
        return;
    const UA_Variant *req = payloadValue(payload, "request-id");
    const UA_Variant *grp = payloadValue(payload, "certificate-group-id");
    const UA_Variant *typ = payloadValue(payload, "certificate-type-id");
    if(!req || !UA_Variant_hasScalarType(req, &UA_TYPES[UA_TYPES_NODEID]))
        return;
    const UA_NodeId *requestId = (const UA_NodeId*)req->data;

    if(type == UA_GDSPULL_REQUEST_ADDED) {
        if(pendingSize == SAMPLE_MAX_PENDING || !grp || !typ ||
           !UA_Variant_hasScalarType(grp, &UA_TYPES[UA_TYPES_NODEID]) ||
           !UA_Variant_hasScalarType(typ, &UA_TYPES[UA_TYPES_NODEID]))
            return;
        SamplePendingRequest *r = &pending[pendingSize++];
        UA_NodeId_copy(requestId, &r->requestId);
        UA_NodeId_copy((const UA_NodeId*)grp->data, &r->groupId);
        UA_NodeId_copy((const UA_NodeId*)typ->data, &r->typeId);
    } else {
        for(size_t i = 0; i < pendingSize; i++) {
            if(!UA_NodeId_equal(&pending[i].requestId, requestId))
                continue;
            UA_NodeId_clear(&pending[i].requestId);
            UA_NodeId_clear(&pending[i].groupId);
            UA_NodeId_clear(&pending[i].typeId);
            pending[i] = pending[--pendingSize];
            break;
        }
    }
    savePending();
}

static UA_StatusCode
parseNodeIdOption(const char *option, const char *value, UA_NodeId *id) {
    UA_StatusCode res = UA_NodeId_parse(id, UA_STRING((char*)(uintptr_t)value));
    if(res != UA_STATUSCODE_GOOD)
        UA_LOG_ERROR(pullLogger, UA_LOGCATEGORY_APPLICATION,
                     "%s: \"%s\" is not a NodeId (e.g. ns=4;g=...)", option, value);
    return res;
}

UA_StatusCode
sample_startGdsPull(UA_Server *server, const SampleGdsPull *o, const char *pkiDir,
                    const UA_ByteString *certificate, const UA_ByteString *privateKey) {
    pullPkiDir = pkiDir;
    pullLogger = UA_Server_getConfig(server)->logging;
    if(!o->appId) {
        UA_LOG_ERROR(pullLogger, UA_LOGCATEGORY_APPLICATION,
                     "--gds-pull needs --gds-pull-app-id (the ApplicationId of "
                     "the registration at the GDS)");
        return UA_STATUSCODE_BADCONFIGURATIONERROR;
    }

    UA_NodeId appId, remoteGroup;
    UA_NodeId_init(&remoteGroup);
    UA_StatusCode res = parseNodeIdOption("--gds-pull-app-id", o->appId, &appId);
    if(res != UA_STATUSCODE_GOOD)
        return res;
    res = parseNodeIdOption("--gds-pull-group",
                            o->group ? o->group : SAMPLE_GDS_PULL_DEFAULT_GROUP,
                            &remoteGroup);
    if(res != UA_STATUSCODE_GOOD) {
        UA_NodeId_clear(&appId);
        return res;
    }

    loadPending();
    UA_NodeId pendingIds[SAMPLE_MAX_PENDING], pendingGroups[SAMPLE_MAX_PENDING],
        pendingTypes[SAMPLE_MAX_PENDING];
    for(size_t i = 0; i < pendingSize; i++) {
        pendingIds[i] = pending[i].requestId;
        pendingGroups[i] = pending[i].groupId;
        pendingTypes[i] = pending[i].typeId;
    }

    UA_String url = UA_STRING((char*)(uintptr_t)o->url);
    UA_String username = UA_STRING((char*)(uintptr_t)(o->username ? o->username : ""));
    UA_String password = UA_STRING((char*)(uintptr_t)(o->password ? o->password : ""));
    UA_NodeId localGroup =
        UA_NS0ID(SERVERCONFIGURATION_CERTIFICATEGROUPS_DEFAULTAPPLICATIONGROUP);
    UA_Double seconds = (o->interval >= 10.0) ? o->interval : 10.0;
    UA_UInt32 interval = (UA_UInt32)(seconds * 1000.0);
    UA_Boolean yes = true;

    UA_KeyValuePair p[14];
    size_t n = 0;
#define SAMPLE_PARAM(k, ptr, t)                                         \
    p[n].key = UA_QUALIFIEDNAME(0, k);                                  \
    UA_Variant_setScalar(&p[n++].value, (void*)(uintptr_t)(ptr), &UA_TYPES[t])
#define SAMPLE_PARAM_ARRAY(k, ptr, size)                                \
    p[n].key = UA_QUALIFIEDNAME(0, k);                                  \
    UA_Variant_setArray(&p[n++].value, ptr, size, &UA_TYPES[UA_TYPES_NODEID])
    SAMPLE_PARAM("endpoint-url", &url, UA_TYPES_STRING);
    SAMPLE_PARAM("client-certificate", certificate, UA_TYPES_BYTESTRING);
    SAMPLE_PARAM("client-key", privateKey, UA_TYPES_BYTESTRING);
    SAMPLE_PARAM("application-id", &appId, UA_TYPES_NODEID);
    SAMPLE_PARAM("cycle-interval", &interval, UA_TYPES_UINT32);
    SAMPLE_PARAM("replace-self-signed", &yes, UA_TYPES_BOOLEAN);
    SAMPLE_PARAM("merge-trustlist", &yes, UA_TYPES_BOOLEAN);
    SAMPLE_PARAM_ARRAY("mappings-local-group-id", &localGroup, 1);
    SAMPLE_PARAM_ARRAY("mappings-remote-group-id", &remoteGroup, 1);
    if(username.length > 0) {
        SAMPLE_PARAM("username", &username, UA_TYPES_STRING);
        SAMPLE_PARAM("password", &password, UA_TYPES_STRING);
    }
    if(pendingSize > 0) {
        SAMPLE_PARAM_ARRAY("pending-request-id", pendingIds, pendingSize);
        SAMPLE_PARAM_ARRAY("pending-certificate-group-id", pendingGroups, pendingSize);
        SAMPLE_PARAM_ARRAY("pending-certificate-type-id", pendingTypes, pendingSize);
    }
#undef SAMPLE_PARAM
#undef SAMPLE_PARAM_ARRAY
    UA_KeyValueMap params = {n, p};

    /* The driver copies the parameters */
    UA_GDSPullRequester *pull = UA_GDSPull_new(params);
    UA_NodeId_clear(&appId);
    UA_NodeId_clear(&remoteGroup);
    if(!pull)
        return UA_STATUSCODE_BADOUTOFMEMORY;
    UA_GDSPull_setNotificationCallback(pull, gdsPullNotification, NULL);
    res = UA_Server_addDriver(server, &pull->drv);
    if(res != UA_STATUSCODE_GOOD) {
        pull->drv.free(&pull->drv);
        return res;
    }
    UA_LOG_INFO(pullLogger, UA_LOGCATEGORY_APPLICATION,
                "GDS PullManagement with %s every %.0f s (%u pending requests)",
                o->url, seconds, (unsigned)pendingSize);
    return UA_STATUSCODE_GOOD;
}

#else

UA_StatusCode
sample_startGdsPull(UA_Server *server, const SampleGdsPull *o, const char *pkiDir,
                    const UA_ByteString *certificate, const UA_ByteString *privateKey) {
    UA_LOG_WARNING(UA_Server_getConfig(server)->logging, UA_LOGCATEGORY_APPLICATION,
                   "Built without UA_ENABLE_DRIVER_GDS_PULL. No GDS PullManagement.");
    return UA_STATUSCODE_GOOD;
}

#endif
