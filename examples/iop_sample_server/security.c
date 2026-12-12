/* This work is licensed under a Creative Commons CCZero 1.0 Universal License.
 * See http://creativecommons.org/publicdomain/zero/1.0/ for more information. */

/* Security configuration of the sample server:
 *
 * - An application certificate for every key type (RSA and all ECC curves).
 *   The certificates are created at the first start and reused afterwards.
 * - The SecurityPolicies and Endpoints for every certificate.
 * - The trust lists (filestore below the PKI directory).
 * - The users and the identity mappings of the well-known Roles.
 * - The GDS Receiver for the PushManagement. */

#include <open62541/client_config_default.h>
#include <open62541/plugin/accesscontrol_default.h>
#include <open62541/plugin/certificategroup_default.h>
#include <open62541/plugin/log_stdout.h>
#include <open62541/plugin/securitypolicy_default.h>
#include <open62541/server_config_default.h>

#include <stdio.h>
#include <string.h>

#include "common.h"
#include "sample_server.h"
#include "sample_util.h"

/* mbedTLS implements the NIST and Brainpool ECC policies from version 3.0 */
#if defined(UA_ENABLE_ENCRYPTION_MBEDTLS) && defined(__has_include)
# if __has_include(<mbedtls/version.h>)
#  include <mbedtls/version.h>
# endif
#endif

#if defined(UA_ENABLE_ENCRYPTION_OPENSSL) || \
    (defined(MBEDTLS_VERSION_NUMBER) && MBEDTLS_VERSION_NUMBER >= 0x03000000)
# define SAMPLE_ECC
#endif

/* The AEAD policies, Curve25519 and Curve448 are only implemented for OpenSSL */
#ifdef UA_ENABLE_ENCRYPTION_OPENSSL
# define SAMPLE_ECC_OPENSSL
#endif

/* Users for the UserName token. Anonymous and X509 user tokens are accepted as
 * well. */
static UA_UsernamePasswordLogin logins[] = {
    {UA_STRING_STATIC("user1"), UA_STRING_STATIC("password")},
    {UA_STRING_STATIC("user2"), UA_STRING_STATIC("password1")},
    {UA_STRING_STATIC("admin"), UA_STRING_STATIC("admin")},
    {UA_STRING_STATIC("operator"), UA_STRING_STATIC("operator")},
    {UA_STRING_STATIC("engineer"), UA_STRING_STATIC("engineer")},
    {UA_STRING_STATIC("supervisor"), UA_STRING_STATIC("supervisor")},
    {UA_STRING_STATIC("observer"), UA_STRING_STATIC("observer")}
};

#ifdef UA_ENABLE_ENCRYPTION

/**
 * Application Certificates
 * ^^^^^^^^^^^^^^^^^^^^^^^^
 * Every ECC SecurityPolicy needs a certificate for its curve. The RSA
 * certificate is shared by the RSA policies and SecurityPolicy#None. The
 * certificates are ``<pki>/ApplCerts/own/certs/sample_server_<name>.der``:
 *
 * ================  ===============  ==========================================
 * Name              Key              SecurityPolicies
 * ================  ===============  ==========================================
 * rsa               RSA 2048         None, Basic256Sha256, Aes128_Sha256_RsaOaep,
 *                                    Aes256_Sha256_RsaPss (Basic128Rsa15 and
 *                                    Basic256 with --deprecated)
 * nistP256          NIST P-256       ECC_nistP256, ECC_nistP256_AesGcm,
 *                                    ECC_nistP256_ChaChaPoly
 * nistP384          NIST P-384       ECC_nistP384
 * brainpoolP256r1   brainpoolP256r1  ECC_brainpoolP256r1
 * brainpoolP384r1   brainpoolP384r1  ECC_brainpoolP384r1
 * curve25519        Ed25519          ECC_curve25519
 * curve448          Ed448            ECC_curve448
 * ================  ===============  ==========================================
 *
 * The SubjectAltNames contain the host name and every --dns-name, so clients
 * that check the host name accept a URL with one of these names (see
 * sample_loadOrCreateCertificate). --create-certificates prints the paths for
 * the exchange with the LDS and the clients. */

typedef enum {
    CERT_RSA = 0,
    CERT_NISTP256,
    CERT_NISTP384,
    CERT_BRAINPOOLP256R1,
    CERT_BRAINPOOLP384R1,
    CERT_CURVE25519,
    CERT_CURVE448,
    CERT_COUNT
} SampleCertificateKind;

typedef struct {
    const char *name;  /* Suffix of the file names */
    const char *curve; /* Curve name for UA_CreateCertificate, NULL for RSA */
    UA_ByteString certificate;
    UA_ByteString privateKey;
} SampleCertificate;

static SampleCertificate certificates[CERT_COUNT] = {
    {"rsa", NULL, {0, NULL}, {0, NULL}},
    {"nistP256", "prime256v1", {0, NULL}, {0, NULL}},
    {"nistP384", "secp384r1", {0, NULL}, {0, NULL}},
    {"brainpoolP256r1", "brainpoolP256r1", {0, NULL}, {0, NULL}},
    {"brainpoolP384r1", "brainpoolP384r1", {0, NULL}, {0, NULL}},
    {"curve25519", "ed25519", {0, NULL}, {0, NULL}},
    {"curve448", "ed448", {0, NULL}, {0, NULL}}
};

/* Is the key type usable with the compiled crypto backend? */
static UA_Boolean
certificateSupported(SampleCertificateKind kind) {
    if(kind == CERT_RSA)
        return true;
#if defined(SAMPLE_ECC_OPENSSL)
    return true;
#elif defined(SAMPLE_ECC)
    return kind != CERT_CURVE25519 && kind != CERT_CURVE448;
#else
    return false;
#endif
}

/* Load the certificate from the PKI directory or create it */
static void
loadOrCreateCertificate(SampleCertificateKind kind, const UA_Logger *logger) {
    SampleCertificate *c = &certificates[kind];

    /* An RSA certificate given on the command line has precedence */
    if(kind == CERT_RSA && sample.certFile && sample.keyFile) {
        c->certificate = loadFile(sample.certFile);
        c->privateKey = loadFile(sample.keyFile);
        if(c->certificate.length == 0 || c->privateKey.length == 0) {
            UA_LOG_ERROR(logger, UA_LOGCATEGORY_APPLICATION,
                         "Could not load the certificate %s or the key %s",
                         sample.certFile, sample.keyFile);
            UA_ByteString_clear(&c->certificate);
            UA_ByteString_clear(&c->privateKey);
        }
        return;
    }

    char name[64];
    snprintf(name, sizeof(name), "sample_server_%s", c->name);
    UA_StatusCode res =
        sample_loadOrCreateCertificate(sample.pkiDir, name, c->curve,
                                       sample.applicationUri, SAMPLE_APPLICATION_NAME,
                                       sample.hostname, sample.dnsNames,
                                       sample.dnsNamesSize, logger,
                                       &c->certificate, &c->privateKey);
    if(res != UA_STATUSCODE_GOOD)
        UA_LOG_WARNING(logger, UA_LOGCATEGORY_APPLICATION,
                       "Could not create the %s certificate: %s",
                       c->name, UA_StatusCode_name(res));
}

static void
clearCertificates(void) {
    for(size_t i = 0; i < CERT_COUNT; i++) {
        UA_ByteString_memZero(&certificates[i].privateKey);
        UA_ByteString_clear(&certificates[i].privateKey);
        UA_ByteString_clear(&certificates[i].certificate);
    }
}

/**
 * Trust Lists
 * ^^^^^^^^^^^
 * The trust lists use the filestore below the PKI directory: ``ApplCerts`` for
 * the client and LDS certificates, ``UserTokenCerts`` for the X509 user
 * certificates. Each has the folders ``trusted/{certs,crl}``,
 * ``issuer/{certs,crl}`` (CA certificates) and ``rejected/certs``.
 *
 * - An untrusted client is rejected with Bad_SecurityChecksFailed, and its
 *   certificate is copied to ``rejected/certs``.
 * - To trust it, move the file to ``trusted/certs``. Linux picks this up at
 *   runtime, other platforms after a restart. Or pass it with --trust, or
 *   push it with a GDS.
 * - ``--trust-all`` accepts every certificate. The GDS then has no trust list
 *   to manage (the TrustList Methods return Bad_NotSupported).
 *
 * The limits are raised to 4 MiB per trust list and 1000 rejected
 * certificates. An IOP collects certificates from many vendors. */

static UA_StatusCode
configureTrustLists(UA_ServerConfig *config) {
    if(sample.trustAll) {
        UA_LOG_WARNING(config->logging, UA_LOGCATEGORY_APPLICATION,
                       "All client and user certificates are accepted (--trust-all)");
        UA_CertificateGroup_AcceptAll(&config->secureChannelPKI);
        UA_CertificateGroup_AcceptAll(&config->sessionPKI);
        /* The GDS PushManagement finds the groups by their NodeId */
        config->secureChannelPKI.certificateGroupId =
            UA_NS0ID(SERVERCONFIGURATION_CERTIFICATEGROUPS_DEFAULTAPPLICATIONGROUP);
        config->sessionPKI.certificateGroupId =
            UA_NS0ID(SERVERCONFIGURATION_CERTIFICATEGROUPS_DEFAULTUSERTOKENGROUP);
        return UA_STATUSCODE_GOOD;
    }

    config->maxTrustListSize = SAMPLE_MAX_TRUSTLIST_SIZE;
    config->maxRejectedListSize = SAMPLE_MAX_REJECTED_LIST_SIZE;
    UA_KeyValuePair params[2];
    UA_KeyValueMap paramsMap = sample_trustListLimits(params);

    UA_NodeId appGroup =
        UA_NS0ID(SERVERCONFIGURATION_CERTIFICATEGROUPS_DEFAULTAPPLICATIONGROUP);
    UA_NodeId userGroup =
        UA_NS0ID(SERVERCONFIGURATION_CERTIFICATEGROUPS_DEFAULTUSERTOKENGROUP);
#if defined(__linux__) || defined(UA_ARCHITECTURE_WIN32) || \
    defined(__APPLE__) || defined(__OpenBSD__)
    /* --trust adds certificates (clients, the LDS) to the trust list */
    sample_installTrustedCertificates(sample.pkiDir, sample.trust, sample.trustSize,
                                      config->logging);
    UA_String pkiDir = UA_STRING((char*)(uintptr_t)sample.pkiDir);
    UA_StatusCode res =
        UA_CertificateGroup_Filestore(&config->secureChannelPKI, &appGroup,
                                      pkiDir, config->logging, &paramsMap);
    if(res != UA_STATUSCODE_GOOD)
        return res;
    res = UA_CertificateGroup_Filestore(&config->sessionPKI, &userGroup,
                                        pkiDir, config->logging, &paramsMap);
    if(res != UA_STATUSCODE_GOOD)
        return res;
    UA_LOG_INFO(config->logging, UA_LOGCATEGORY_APPLICATION,
                "Trust lists are stored in %s/ApplCerts and %s/UserTokenCerts",
                sample.pkiDir, sample.pkiDir);
    return UA_STATUSCODE_GOOD;
#else
    /* No filestore on this platform. Start with empty trust lists that can be
     * filled with the GDS PushManagement. */
    UA_StatusCode res =
        UA_CertificateGroup_Memorystore(&config->secureChannelPKI, &appGroup,
                                        NULL, config->logging, &paramsMap);
    if(res != UA_STATUSCODE_GOOD)
        return res;
    return UA_CertificateGroup_Memorystore(&config->sessionPKI, &userGroup,
                                           NULL, config->logging, &paramsMap);
#endif
}

/**
 * SecurityPolicies and Endpoints
 * ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^
 * Every policy except None is offered with Sign and SignAndEncrypt. With
 * OpenSSL that makes 23 Endpoints: None plus 11 policies with two modes each.
 * mbedTLS (>= 3.0) lacks the AEAD, Curve25519 and Curve448 policies. The
 * server logs ECC_nistP256, ECC_nistP384 and the Brainpool policies as
 * deprecated (OPC UA Part 7 supersedes them with the AEAD variants). */

static void
logPolicy(const UA_ServerConfig *config, const char *name, UA_StatusCode res) {
    if(res == UA_STATUSCODE_GOOD)
        UA_LOG_INFO(config->logging, UA_LOGCATEGORY_APPLICATION,
                    "SecurityPolicy %s enabled", name);
    else
        UA_LOG_WARNING(config->logging, UA_LOGCATEGORY_APPLICATION,
                       "SecurityPolicy %s could not be enabled: %s",
                       name, UA_StatusCode_name(res));
}

typedef UA_StatusCode
(*AddPolicyFunction)(UA_ServerConfig *config, const UA_ByteString *certificate,
                     const UA_ByteString *privateKey);

static void
addPolicy(UA_ServerConfig *config, const char *name,
          SampleCertificateKind kind, AddPolicyFunction add) {
    SampleCertificate *c = &certificates[kind];
    if(c->certificate.length == 0) {
        UA_LOG_WARNING(config->logging, UA_LOGCATEGORY_APPLICATION,
                       "SecurityPolicy %s is skipped, there is no %s certificate",
                       name, c->name);
        return;
    }
    logPolicy(config, name, add(config, &c->certificate, &c->privateKey));
}

static void
addSecurityPolicies(UA_ServerConfig *config) {
    /* SecurityPolicy#None is always added. The GetEndpoints and FindServers
     * discovery Services run on an unsecured channel. With --no-none only the
     * Endpoint is left out. */
    logPolicy(config, "None",
              UA_ServerConfig_addSecurityPolicyNone(config,
                                                    &certificates[CERT_RSA].certificate));

    if(sample.deprecated) {
        addPolicy(config, "Basic128Rsa15", CERT_RSA,
                  UA_ServerConfig_addSecurityPolicyBasic128Rsa15);
        addPolicy(config, "Basic256", CERT_RSA,
                  UA_ServerConfig_addSecurityPolicyBasic256);
    }
    addPolicy(config, "Basic256Sha256", CERT_RSA,
              UA_ServerConfig_addSecurityPolicyBasic256Sha256);
    addPolicy(config, "Aes128_Sha256_RsaOaep", CERT_RSA,
              UA_ServerConfig_addSecurityPolicyAes128Sha256RsaOaep);
    addPolicy(config, "Aes256_Sha256_RsaPss", CERT_RSA,
              UA_ServerConfig_addSecurityPolicyAes256Sha256RsaPss);

#ifdef SAMPLE_ECC
    addPolicy(config, "ECC_nistP256", CERT_NISTP256,
              UA_ServerConfig_addSecurityPolicyEccNistP256);
    addPolicy(config, "ECC_nistP384", CERT_NISTP384,
              UA_ServerConfig_addSecurityPolicyEccNistP384);
    addPolicy(config, "ECC_brainpoolP256r1", CERT_BRAINPOOLP256R1,
              UA_ServerConfig_addSecurityPolicyEccBrainpoolP256r1);
    addPolicy(config, "ECC_brainpoolP384r1", CERT_BRAINPOOLP384R1,
              UA_ServerConfig_addSecurityPolicyEccBrainpoolP384r1);
#else
    UA_LOG_WARNING(config->logging, UA_LOGCATEGORY_APPLICATION,
                   "The ECC SecurityPolicies need OpenSSL or mbedTLS >= 3.0");
#endif

#ifdef SAMPLE_ECC_OPENSSL
    addPolicy(config, "ECC_nistP256_AesGcm", CERT_NISTP256,
              UA_ServerConfig_addSecurityPolicyEccNistP256AesGcm);
    addPolicy(config, "ECC_nistP256_ChaChaPoly", CERT_NISTP256,
              UA_ServerConfig_addSecurityPolicyEccNistP256ChaChaPoly);
    addPolicy(config, "ECC_curve25519", CERT_CURVE25519,
              UA_ServerConfig_addSecurityPolicyEccCurve25519);
    addPolicy(config, "ECC_curve448", CERT_CURVE448,
              UA_ServerConfig_addSecurityPolicyEccCurve448);
#else
    UA_LOG_WARNING(config->logging, UA_LOGCATEGORY_APPLICATION,
                   "The AEAD, Curve25519 and Curve448 ECC SecurityPolicies "
                   "need OpenSSL");
#endif
}

/* Sign and SignAndEncrypt Endpoints for every SecurityPolicy. The None Endpoint
 * unless disabled. */
static UA_StatusCode
addEndpoints(UA_ServerConfig *config) {
    UA_StatusCode res = UA_STATUSCODE_GOOD;
    for(size_t i = 0; i < config->securityPoliciesSize; i++) {
        const UA_String uri = config->securityPolicies[i].policyUri;
        if(UA_String_equal(&uri, &UA_SECURITY_POLICY_NONE_URI)) {
            if(!sample.noNone)
                res |= UA_ServerConfig_addEndpoint(config, uri,
                                                   UA_MESSAGESECURITYMODE_NONE);
            continue;
        }
        res |= UA_ServerConfig_addEndpoint(config, uri, UA_MESSAGESECURITYMODE_SIGN);
        res |= UA_ServerConfig_addEndpoint(config, uri,
                                           UA_MESSAGESECURITYMODE_SIGNANDENCRYPT);
    }
    return res;
}

#endif /* UA_ENABLE_ENCRYPTION */

UA_StatusCode
sample_createCertificates(const UA_Logger *logger) {
#ifdef UA_ENABLE_ENCRYPTION
    for(size_t i = 0; i < CERT_COUNT; i++) {
        if(!certificateSupported((SampleCertificateKind)i))
            continue;
        loadOrCreateCertificate((SampleCertificateKind)i, logger);
        if(certificates[i].certificate.length > 0)
            printf("%s/ApplCerts/own/certs/sample_server_%s.der\n", sample.pkiDir,
                   certificates[i].name);
    }
    UA_StatusCode res = certificates[CERT_RSA].certificate.length > 0 ?
        UA_STATUSCODE_GOOD : UA_STATUSCODE_BADCERTIFICATEINVALID;
    clearCertificates();
    return res;
#else
    UA_LOG_ERROR(logger, UA_LOGCATEGORY_APPLICATION,
                 "Built without encryption. There are no certificates.");
    return UA_STATUSCODE_BADNOTSUPPORTED;
#endif
}

UA_StatusCode
sample_configureSecurity(UA_ServerConfig *config) {
#ifdef UA_ENABLE_ENCRYPTION
    UA_StatusCode res = UA_ServerConfig_setBasics_withPort(config, sample.port);
    if(res != UA_STATUSCODE_GOOD)
        return res;

    for(size_t i = 0; i < CERT_COUNT; i++) {
        if(certificateSupported((SampleCertificateKind)i))
            loadOrCreateCertificate((SampleCertificateKind)i, config->logging);
    }
    if(certificates[CERT_RSA].certificate.length == 0) {
        UA_LOG_FATAL(config->logging, UA_LOGCATEGORY_APPLICATION,
                     "No RSA application certificate available");
        clearCertificates();
        return UA_STATUSCODE_BADCERTIFICATEINVALID;
    }

    /* The certificate verification is configured before the SecurityPolicies */
    res = configureTrustLists(config);
    if(res == UA_STATUSCODE_GOOD) {
        addSecurityPolicies(config);
        res = addEndpoints(config);
    }
#ifdef UA_ENABLE_DRIVER_GDS_RECEIVER
    /* A certificate pushed by a GDS is used again after a restart. Not for a
     * certificate given with --cert/--key. */
    if(res == UA_STATUSCODE_GOOD && !(sample.certFile && sample.keyFile))
        sample_storePushedCertificates(config, sample.pkiDir, "sample_server_rsa");
#endif

    /* The SecurityPolicies keep their own copy */
    clearCertificates();
    return res;
#else
    UA_LOG_WARNING(UA_Log_Stdout, UA_LOGCATEGORY_APPLICATION,
                   "Built without encryption. Only SecurityPolicy#None is offered.");
    return UA_ServerConfig_setMinimal(config, sample.port, NULL);
#endif
}

/**
 * Users and Roles
 * ^^^^^^^^^^^^^^^
 * Every Endpoint offers the UserTokenPolicies Anonymous, UserName and X509,
 * each once. On a secured Endpoint the token uses the SecurityPolicy of the
 * Endpoint, on the None Endpoint the server chooses an encrypting
 * SecurityPolicy for UserName and X509. UserName tokens are rejected on
 * unencrypted channels unless --allow-none-password is given. X509 user
 * certificates must be trusted in ``<pki>/UserTokenCerts``. A Session can be
 * re-activated with the same identity only (Bad_IdentityChangeNotSupported
 * otherwise).
 *
 * With RBAC the well-known Roles get an identity mapping for the users of the
 * same name (see ``logins`` above and ``roleMappings`` below). ``admin`` is
 * SecurityAdmin (GDS PushManagement, RoleSet administration) and
 * ConfigureAdmin. Every Session also has the Role Anonymous, every
 * authenticated user AuthenticatedUser, and an accepted client certificate on
 * a signed channel adds TrustedApplication. The mappings are visible in
 * ``Server/ServerCapabilities/RoleSet``. Its Methods (AddRole, AddIdentity,
 * ...) need SecurityAdmin and an encrypted SecureChannel.
 *
 * Nodes without RolePermissions stay accessible for everybody
 * (allPermissionsForAnonymous), so that the RBAC only restricts the nodes
 * below ``SampleServer/AccessControl`` (extras.c) and the GDS
 * PushManagement. */

#ifdef UA_ENABLE_RBAC
static const struct {
    const char *role;
    const char *user;
} roleMappings[] = {
    {"SecurityAdmin", "admin"},
    {"ConfigureAdmin", "admin"},
    {"Operator", "operator"},
    {"Engineer", "engineer"},
    {"Supervisor", "supervisor"},
    {"Observer", "observer"}
};

/* The server creates the well-known Roles. Their identity mapping rules are
 * replaced after the server is created. */
UA_StatusCode
sample_configureRoles(UA_Server *server) {
    UA_StatusCode res = UA_STATUSCODE_GOOD;
    const size_t count = sizeof(roleMappings) / sizeof(roleMappings[0]);
    for(size_t i = 0; i < count; i++) {
        /* Without Application and Endpoint filters */
        UA_IdentityMappingRuleType rule;
        UA_IdentityMappingRuleType_init(&rule);
        rule.criteriaType = UA_IDENTITYCRITERIATYPE_USERNAME;
        rule.criteria = UA_STRING((char*)(uintptr_t)roleMappings[i].user);
        UA_Role role;
        UA_Role_init(&role);
        role.roleName = UA_QUALIFIEDNAME(0, (char*)(uintptr_t)roleMappings[i].role);
        role.identityMappingRules = &rule;
        role.identityMappingRulesSize = 1;
        UA_StatusCode res2 = UA_Server_updateRole(server, &role);
        if(res2 != UA_STATUSCODE_GOOD)
            UA_LOG_WARNING(UA_Server_getConfig(server)->logging,
                           UA_LOGCATEGORY_APPLICATION,
                           "Could not map the user %s to the Role %s: %s",
                           roleMappings[i].user, roleMappings[i].role,
                           UA_StatusCode_name(res2));
        res |= res2;
    }
    return res;
}
#else
UA_StatusCode
sample_configureRoles(UA_Server *server) {
    (void)server;
    return UA_STATUSCODE_GOOD;
}
#endif

UA_StatusCode
sample_configureUsers(UA_ServerConfig *config) {
    config->allowNonePolicyPassword = sample.allowNonePassword;

    /* One set of UserTokenPolicies. The server copies all of them into every
     * Endpoint and sets their SecurityPolicy per Endpoint, the URI given here
     * is replaced. With NULL the AccessControl creates a set for every
     * SecurityPolicy and every Endpoint lists each UserTokenPolicy once per
     * SecurityPolicy. The last SecurityPolicy is an encrypting one, so that no
     * warnings about unencrypted credentials are logged. */
    const UA_String *utpUri = (config->securityPoliciesSize > 0) ?
        &config->securityPolicies[config->securityPoliciesSize - 1].policyUri : NULL;
    UA_StatusCode res =
        UA_AccessControl_default(config, true, utpUri,
                                 sizeof(logins) / sizeof(logins[0]), logins);
    if(res != UA_STATUSCODE_GOOD)
        return res;

#ifdef UA_ENABLE_RBAC
    /* Nodes without RolePermissions stay accessible for everybody */
    config->allPermissionsForAnonymous = true;
#endif
    return res;
}

/**
 * GDS PushManagement
 * ^^^^^^^^^^^^^^^^^^
 * The GDS Receiver exposes ``Server/ServerConfiguration`` with the Methods
 * UpdateCertificate, CreateSigningRequest (RegenerateKey creates a new key),
 * GetRejectedList and ApplyChanges, and the TrustList Objects (Open, Read,
 * Write, Close, CloseAndUpdate, AddCertificate, RemoveCertificate,
 * OpenWithMasks) of the DefaultApplicationGroup and the
 * DefaultUserTokenGroup.
 *
 * - All Methods need the SecurityAdmin Role (user ``admin``) and an encrypted
 *   SecureChannel. Other users get Bad_UserAccessDenied.
 * - A GDS writes the trust list and the certificate in separate transactions,
 *   each followed by ApplyChanges: the TrustList cannot be opened while an
 *   UpdateCertificate waits for ApplyChanges (Bad_TransactionPending,
 *   Part 12 7.8.2.2).
 * - Pushed trust lists are written to the filestore folders. A pushed trust
 *   list replaces them; --trust certificates are copied in again at the next
 *   start.
 * - A pushed RSA certificate replaces the certificate of every policy that
 *   used the old one, including None, without a restart. It is stored in
 *   ``<pki>/ApplCerts/own`` (sample_storePushedCertificates in
 *   sample_util.c), so it is used again after a restart.
 * - Only the RSA certificate types are supported. The ECC certificates
 *   cannot be pushed. */

UA_StatusCode
sample_addGdsReceiver(void) {
#ifdef UA_ENABLE_DRIVER_GDS_RECEIVER
    UA_GDSReceiver *receiver = UA_GDSReceiver_new();
    if(!receiver)
        return UA_STATUSCODE_BADOUTOFMEMORY;
    UA_StatusCode res = UA_Server_addDriver(sample.server, &receiver->drv);
    if(res != UA_STATUSCODE_GOOD) {
        receiver->drv.free(&receiver->drv);
        return res;
    }
    sample.gdsReceiver = receiver;
    return UA_STATUSCODE_GOOD;
#else
    UA_LOG_WARNING(UA_Server_getConfig(sample.server)->logging,
                   UA_LOGCATEGORY_APPLICATION,
                   "Built without UA_ENABLE_DRIVER_GDS_RECEIVER. "
                   "No GDS PushManagement.");
    return UA_STATUSCODE_GOOD;
#endif
}

/**
 * Registration at the LDS
 * ^^^^^^^^^^^^^^^^^^^^^^^
 * A server registers with its own application certificate over an encrypted
 * SecureChannel (OPC UA Part 4, 5.4.5). The client uses the RSA certificate
 * with Basic256Sha256:
 *
 * - The certificate is the one of the running Basic256Sha256 policy. After a
 *   GDS UpdateCertificate this is the pushed certificate. If the GDS pushed a
 *   new private key as well, the stored key does not fit, and the stored
 *   certificate is used.
 * - The certificate of the LDS is verified with the trust list of the server
 *   (<pki>/ApplCerts). An untrusted LDS certificate is copied to the rejected
 *   folder, and the registration fails with Bad_CertificateUntrusted. Pass
 *   the LDS certificate with --trust. --trust-all accepts every LDS
 *   certificate.
 * - The registration opens only a SecureChannel, no Session.
 *
 * With --lds-none the registration uses SecurityPolicy#None, for an LDS
 * without encryption. */

#ifdef UA_ENABLE_ENCRYPTION
static const UA_String basic256Sha256Uri =
    UA_STRING_STATIC("http://opcfoundation.org/UA/SecurityPolicy#Basic256Sha256");

/* The certificate of the running Basic256Sha256 policy if the stored key fits */
static UA_StatusCode
currentRegistrationCertificate(const UA_ByteString *privateKey,
                               UA_ByteString *certificate, const UA_Logger *logger) {
    UA_ServerConfig *sc = UA_Server_getConfig(sample.server);
    for(size_t i = 0; i < sc->securityPoliciesSize; i++) {
        const UA_SecurityPolicy *sp = &sc->securityPolicies[i];
        if(!UA_String_equal(&sp->policyUri, &basic256Sha256Uri))
            continue;
        if(UA_ByteString_equal(&sp->localCertificate, certificate))
            return UA_STATUSCODE_GOOD; /* Unchanged */
        if(UA_CertificateUtils_checkKeyPair(&sp->localCertificate, privateKey) !=
           UA_STATUSCODE_GOOD) {
            UA_LOG_WARNING(logger, UA_LOGCATEGORY_APPLICATION,
                           "The application certificate was replaced together with "
                           "its private key. The LDS registration uses the stored "
                           "certificate.");
            return UA_STATUSCODE_GOOD;
        }
        UA_ByteString_clear(certificate);
        return UA_ByteString_copy(&sp->localCertificate, certificate);
    }
    return UA_STATUSCODE_GOOD;
}

/* The RSA certificate and key for the registration: from --cert/--key or the
 * PKI directory, where a GDS push stores a new certificate and key. A missing
 * file is an error, the registration does not create a new certificate. */
static UA_StatusCode
loadRegistrationCertificate(SampleCertificate *c, const UA_Logger *logger) {
    char certPath[1024], keyPath[1024];
    if(sample.certFile && sample.keyFile) {
        snprintf(certPath, sizeof(certPath), "%s", sample.certFile);
        snprintf(keyPath, sizeof(keyPath), "%s", sample.keyFile);
    } else {
        snprintf(certPath, sizeof(certPath), "%s/ApplCerts/own/certs/sample_server_rsa.der",
                 sample.pkiDir);
        snprintf(keyPath, sizeof(keyPath), "%s/ApplCerts/own/private/sample_server_rsa.key",
                 sample.pkiDir);
    }
    c->certificate = loadFile(certPath);
    c->privateKey = loadFile(keyPath);
    if(c->certificate.length > 0 && c->privateKey.length > 0)
        return UA_STATUSCODE_GOOD;
    UA_LOG_ERROR(logger, UA_LOGCATEGORY_APPLICATION,
                 "Could not read the certificate %s or the key %s", certPath, keyPath);
    return UA_STATUSCODE_BADCERTIFICATEINVALID;
}

/* Verify the LDS certificate with the trust list of the server */
static UA_StatusCode
configureLdsVerification(UA_ClientConfig *cc) {
    if(cc->certificateVerification.clear)
        cc->certificateVerification.clear(&cc->certificateVerification);
    if(sample.trustAll) {
        UA_CertificateGroup_AcceptAll(&cc->certificateVerification);
        return UA_STATUSCODE_GOOD;
    }
    UA_NodeId appGroup =
        UA_NS0ID(SERVERCONFIGURATION_CERTIFICATEGROUPS_DEFAULTAPPLICATIONGROUP);
    UA_KeyValuePair params[2];
    UA_KeyValueMap limits = sample_trustListLimits(params);
#if defined(__linux__) || defined(UA_ARCHITECTURE_WIN32) || \
    defined(__APPLE__) || defined(__OpenBSD__)
    /* Loaded for every registration, so trust list changes (including those
     * of a GDS) apply to the next registration */
    UA_String pkiDir = UA_STRING((char*)(uintptr_t)sample.pkiDir);
    return UA_CertificateGroup_Filestore(&cc->certificateVerification, &appGroup,
                                         pkiDir, cc->logging, &limits);
#else
    /* A snapshot of the current trust list of the server */
    UA_CertificateGroup *serverGroup = &UA_Server_getConfig(sample.server)->secureChannelPKI;
    UA_TrustListDataType list;
    UA_TrustListDataType_init(&list);
    list.specifiedLists = UA_TRUSTLISTMASKS_ALL;
    UA_StatusCode res = serverGroup->getTrustList ?
        serverGroup->getTrustList(serverGroup, &list) : UA_STATUSCODE_GOOD;
    if(res == UA_STATUSCODE_GOOD)
        res = UA_CertificateGroup_Memorystore(&cc->certificateVerification, &appGroup,
                                              &list, cc->logging, &limits);
    UA_TrustListDataType_clear(&list);
    return res;
#endif
}
#endif /* UA_ENABLE_ENCRYPTION */

UA_StatusCode
sample_configureDiscoveryClient(UA_ClientConfig *cc) {
    memset(cc, 0, sizeof(UA_ClientConfig));
    cc->logging = UA_Log_Stdout_new(sample.logLevel);
    /* The registration runs in the EventLoop of the server */
    cc->eventLoop = UA_Server_getConfig(sample.server)->eventLoop;
    cc->externalEventLoop = true;
    UA_StatusCode res = UA_ClientConfig_setDefault(cc);
    if(res != UA_STATUSCODE_GOOD)
        return res;
    cc->securityMode = UA_MESSAGESECURITYMODE_NONE;

#ifdef UA_ENABLE_ENCRYPTION
    if(sample.ldsNone)
        return UA_STATUSCODE_GOOD;

    SampleCertificate *rsa = &certificates[CERT_RSA];
    res = loadRegistrationCertificate(rsa, cc->logging);
    if(res == UA_STATUSCODE_GOOD)
        res = currentRegistrationCertificate(&rsa->privateKey, &rsa->certificate,
                                             cc->logging);
    if(res != UA_STATUSCODE_GOOD) {
        clearCertificates();
        return res;
    }
    UA_SecurityPolicy *policies = (UA_SecurityPolicy*)
        UA_realloc(cc->securityPolicies,
                   sizeof(UA_SecurityPolicy) * (cc->securityPoliciesSize + 1));
    if(!policies) {
        clearCertificates();
        return UA_STATUSCODE_BADOUTOFMEMORY;
    }
    cc->securityPolicies = policies;
    res = UA_SecurityPolicy_Basic256Sha256(&policies[cc->securityPoliciesSize],
                                           rsa->certificate, rsa->privateKey,
                                           cc->logging);
    clearCertificates();
    if(res != UA_STATUSCODE_GOOD)
        return res;
    cc->securityPoliciesSize++;

    res = configureLdsVerification(cc);
    if(res != UA_STATUSCODE_GOOD)
        return res;
    cc->securityMode = UA_MESSAGESECURITYMODE_SIGNANDENCRYPT;
    UA_String_clear(&cc->securityPolicyUri);
    UA_String_copy(&basic256Sha256Uri, &cc->securityPolicyUri);
    /* Must match the ApplicationUri in the certificate */
    UA_String_clear(&cc->clientDescription.applicationUri);
    cc->clientDescription.applicationUri = UA_STRING_ALLOC(sample.applicationUri);
#endif
    return UA_STATUSCODE_GOOD;
}
