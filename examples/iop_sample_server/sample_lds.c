/* This work is licensed under a Creative Commons CCZero 1.0 Universal License.
 * See http://creativecommons.org/publicdomain/zero/1.0/ for more information. */

/**
 * Sample Local Discovery Server
 * -----------------------------
 * A Local Discovery Server (LDS, OPC UA Part 12) on port 4840 for the sample
 * server. Servers register with RegisterServer2 / RegisterServer. Clients find
 * them with FindServers (the LDS itself and every registered server) and then
 * call GetEndpoints on the returned DiscoveryUrls.
 *
 * - ApplicationType DiscoveryServer, ApplicationUri urn:open62541:SampleLDS.
 * - SecurityPolicies None, Basic256Sha256, Aes128_Sha256_RsaOaep and
 *   Aes256_Sha256_RsaPss with Sign and SignAndEncrypt (7 Endpoints). The RSA
 *   certificate is created at the first start in the PKI directory (default
 *   ./pki_lds), with the same layout as the sample server.
 * - The certificate of a registering server must be in the trust list
 *   (<pki>/ApplCerts/trusted/certs). Otherwise the SecureChannel is rejected
 *   and the certificate is copied to <pki>/ApplCerts/rejected/certs. Trust it
 *   with --trust <cert>, by moving the file to trusted/certs (Linux picks this
 *   up at runtime, other platforms after a restart), or accept every
 *   certificate with --trust-all.
 * - Servers that do not re-register within --cleanup-timeout are removed.
 *   open62541 does not call discoveryNotificationCallback for RegisterServer
 *   yet, so the LDS cannot log registrations or announce the registered
 *   servers over mDNS.
 * - GDS PushManagement (ServerConfiguration, TrustLists) as in the sample
 *   server, for the user admin (password admin, Role SecurityAdmin) over an
 *   encrypted SecureChannel. A pushed certificate is stored in the PKI
 *   directory.
 * - With --mdns the LDS announces itself over multicast DNS as
 *   SampleLDS-<hostname> with the capability "LDS", listens for the
 *   announcements of other servers (and queries them every 30 s) and lists
 *   them in FindServersOnNetwork (LDS-ME). Another mDNS responder on port 5353
 *   (macOS, Avahi) can prevent the announcement.
 * - The DI companion specification is loaded in namespace 2.
 *
 * ``--help`` lists the command line options. */

#include <open62541/plugin/accesscontrol_default.h>
#include <open62541/plugin/certificategroup_default.h>
#include <open62541/plugin/log_stdout.h>
#include <open62541/server.h>
#include <open62541/server_config_default.h>

#if defined(UA_ENABLE_DRIVER_MDNS_MDNSD) || defined(UA_ENABLE_DRIVER_MDNS_AVAHI)
# define LDS_MDNS
# include <open62541/driver/mdns.h>
#endif
#ifdef UA_ENABLE_DRIVER_GDS_RECEIVER
# include <open62541/driver/gds_receiver.h>
#endif

#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "common.h"
#include "sample_util.h"

#define LDS_APPLICATION_URI "urn:open62541:SampleLDS"
#define LDS_APPLICATION_NAME "open62541 Sample LDS"
#define LDS_PRODUCT_URI "https://open62541.org/SampleLDS"
#define LDS_MAX_TRUST 32

/* The defaults of the command line options */
static struct {
    UA_UInt16 port;
    UA_LogLevel logLevel;
    const char *hostname;
    const char *dnsNames[SAMPLE_MAX_DNS_NAMES];
    size_t dnsNamesSize;
    const char *applicationUri;
    const char *pkiDir;
    UA_Boolean trustAll;
    const char *trust[LDS_MAX_TRUST];
    size_t trustSize;
    UA_UInt32 cleanupTimeout;
    UA_Boolean createCertificates;
    UA_Boolean mdns;
    const char *mdnsInterface;
} lds = {
    .port = 4840,
    .logLevel = UA_LOGLEVEL_INFO,
    .applicationUri = LDS_APPLICATION_URI,
    .pkiDir = "pki_lds",
    .cleanupTimeout = 60 * 60
};

static const SampleOption options[] = {
    SAMPLE_OPTION("--port", "<port>", SAMPLE_OPT_UINT16, &lds.port,
                  "TCP port (default 4840)"),
    SAMPLE_OPTION("--hostname", "<name>", SAMPLE_OPT_STRING, &lds.hostname,
                  "Host name in the certificate (default: system)"),
    SAMPLE_LIST("--dns-name", "<name>", lds.dnsNames, &lds.dnsNamesSize,
                SAMPLE_MAX_DNS_NAMES, "Additional DNS name (e.g. the FQDN) in the\n"
                "certificate and the DiscoveryUrls, repeatable"),
    SAMPLE_OPTION("--app-uri", "<uri>", SAMPLE_OPT_STRING, &lds.applicationUri,
                  "ApplicationUri (default " LDS_APPLICATION_URI ")"),
    SAMPLE_OPTION("--log-level", "<level>", SAMPLE_OPT_LOGLEVEL, &lds.logLevel,
                  "trace|debug|info|warning|error|fatal (default info)"),
    SAMPLE_OPTION("--pki", "<dir>", SAMPLE_OPT_STRING, &lds.pkiDir,
                  "PKI directory (default ./pki_lds)"),
    SAMPLE_LIST("--trust", "<cert>", lds.trust, &lds.trustSize, LDS_MAX_TRUST,
                "Trust the certificate of a registering server,\nrepeatable"),
    SAMPLE_FLAG("--trust-all", &lds.trustAll, "Accept every certificate"),
    SAMPLE_FLAG("--create-certificates", &lds.createCertificates,
                "Create the application certificate and exit"),
    SAMPLE_OPTION("--cleanup-timeout", "<s>", SAMPLE_OPT_UINT32, &lds.cleanupTimeout,
                  "Remove servers that did not re-register within\n"
                  "the timeout, 0 = never (default 3600, min. 10)"),
    SAMPLE_FLAG("--mdns", &lds.mdns,
                "Announce the LDS over multicast DNS and list the\n"
                "discovered servers (LDS-ME)"),
    SAMPLE_OPTION("--mdns-interface", "<if>", SAMPLE_OPT_STRING, &lds.mdnsInterface,
                  "Network interface for mDNS")
};

static volatile UA_Boolean running = true;

static void
stopHandler(int sig) {
    (void)sig;
    running = false;
}

/**
 * Security
 * ^^^^^^^^ */

#ifdef UA_ENABLE_ENCRYPTION

static UA_StatusCode
loadCertificate(const UA_Logger *logger, UA_ByteString *cert, UA_ByteString *key) {
    return sample_loadOrCreateCertificate(lds.pkiDir, "sample_lds_rsa", NULL,
                                          lds.applicationUri, LDS_APPLICATION_NAME,
                                          lds.hostname, lds.dnsNames, lds.dnsNamesSize,
                                          logger, cert, key);
}

static UA_StatusCode
configureTrustLists(UA_ServerConfig *config) {
    UA_NodeId appGroup =
        UA_NS0ID(SERVERCONFIGURATION_CERTIFICATEGROUPS_DEFAULTAPPLICATIONGROUP);
    UA_NodeId userGroup =
        UA_NS0ID(SERVERCONFIGURATION_CERTIFICATEGROUPS_DEFAULTUSERTOKENGROUP);
    if(lds.trustAll) {
        UA_LOG_WARNING(config->logging, UA_LOGCATEGORY_APPLICATION,
                       "All certificates are accepted (--trust-all)");
        UA_CertificateGroup_AcceptAll(&config->secureChannelPKI);
        UA_CertificateGroup_AcceptAll(&config->sessionPKI);
        config->secureChannelPKI.certificateGroupId = appGroup;
        config->sessionPKI.certificateGroupId = userGroup;
        return UA_STATUSCODE_GOOD;
    }

    sample_installTrustedCertificates(lds.pkiDir, lds.trust, lds.trustSize,
                                      config->logging);
#if defined(__linux__) || defined(UA_ARCHITECTURE_WIN32) || \
    defined(__APPLE__) || defined(__OpenBSD__)
    /* Allow large trust lists, as in the sample server */
    config->maxTrustListSize = SAMPLE_MAX_TRUSTLIST_SIZE;
    config->maxRejectedListSize = SAMPLE_MAX_REJECTED_LIST_SIZE;
    UA_KeyValuePair params[2];
    UA_KeyValueMap paramsMap = sample_trustListLimits(params);
    UA_String pkiDir = UA_STRING((char*)(uintptr_t)lds.pkiDir);
    UA_StatusCode res =
        UA_CertificateGroup_Filestore(&config->secureChannelPKI, &appGroup,
                                      pkiDir, config->logging, &paramsMap);
    if(res != UA_STATUSCODE_GOOD)
        return res;
    return UA_CertificateGroup_Filestore(&config->sessionPKI, &userGroup,
                                         pkiDir, config->logging, &paramsMap);
#else
    UA_LOG_WARNING(config->logging, UA_LOGCATEGORY_APPLICATION,
                   "No filestore on this platform. Use --trust-all.");
    return UA_STATUSCODE_GOOD;
#endif
}

static UA_StatusCode
configureSecurity(UA_ServerConfig *config) {
    UA_StatusCode res = UA_ServerConfig_setBasics_withPort(config, lds.port);
    if(res != UA_STATUSCODE_GOOD)
        return res;

    UA_ByteString cert = UA_BYTESTRING_NULL, key = UA_BYTESTRING_NULL;
    res = loadCertificate(config->logging, &cert, &key);
    if(res != UA_STATUSCODE_GOOD)
        return res;

    /* The certificate verification is configured before the SecurityPolicies */
    res = configureTrustLists(config);
    if(res == UA_STATUSCODE_GOOD) {
        res |= UA_ServerConfig_addSecurityPolicyNone(config, &cert);
        res |= UA_ServerConfig_addSecurityPolicyBasic256Sha256(config, &cert, &key);
        res |= UA_ServerConfig_addSecurityPolicyAes128Sha256RsaOaep(config, &cert, &key);
        res |= UA_ServerConfig_addSecurityPolicyAes256Sha256RsaPss(config, &cert, &key);
    }
    if(res == UA_STATUSCODE_GOOD)
        res = UA_ServerConfig_addAllEndpoints(config);
#ifdef UA_ENABLE_DRIVER_GDS_RECEIVER
    if(res == UA_STATUSCODE_GOOD)
        sample_storePushedCertificates(config, lds.pkiDir, "sample_lds_rsa");
#endif
    UA_ByteString_memZero(&key);
    UA_ByteString_clear(&key);
    UA_ByteString_clear(&cert);
    return res;
}

#endif /* UA_ENABLE_ENCRYPTION */

/**
 * GDS PushManagement
 * ^^^^^^^^^^^^^^^^^^
 * The GDS Receiver adds the ServerConfiguration Object. Its Methods need the
 * SecurityAdmin Role, which the user admin gets. Anonymous sessions keep the
 * access to everything else (FindServers etc. need no session anyway). */

#ifdef UA_ENABLE_DRIVER_GDS_RECEIVER
static UA_UsernamePasswordLogin ldsLogins[] = {
    {UA_STRING_STATIC("admin"), UA_STRING_STATIC("admin")}
};

#ifdef UA_ENABLE_RBAC
/* The server creates the well-known Roles. The SecurityAdmin Role gets the
 * user admin after the server is created. */
static UA_StatusCode
configureSecurityAdmin(UA_Server *server) {
    UA_IdentityMappingRuleType rule;
    UA_IdentityMappingRuleType_init(&rule);
    rule.criteriaType = UA_IDENTITYCRITERIATYPE_USERNAME;
    rule.criteria = UA_STRING("admin");
    UA_Role role;
    UA_Role_init(&role);
    role.roleName = UA_QUALIFIEDNAME(0, "SecurityAdmin");
    role.identityMappingRules = &rule;
    role.identityMappingRulesSize = 1;
    return UA_Server_updateRole(server, &role);
}
#endif

static UA_StatusCode
addGdsReceiver(UA_Server *server) {
    UA_GDSReceiver *receiver = UA_GDSReceiver_new();
    if(!receiver)
        return UA_STATUSCODE_BADOUTOFMEMORY;
    UA_StatusCode res = UA_Server_addDriver(server, &receiver->drv);
    if(res != UA_STATUSCODE_GOOD)
        receiver->drv.free(&receiver->drv);
    return res;
}
#endif /* UA_ENABLE_DRIVER_GDS_RECEIVER */

/**
 * Multicast DNS (LDS-ME)
 * ^^^^^^^^^^^^^^^^^^^^^^ */

#ifdef LDS_MDNS
static UA_StatusCode
addMdnsDriver(UA_Server *server) {
    UA_Boolean enabled = true;
    UA_UInt32 queryInterval = 30;
    UA_String interface = UA_STRING((char*)(uintptr_t)lds.mdnsInterface);
    UA_KeyValuePair params[6];
    params[0].key = UA_QUALIFIEDNAME(0, "listen");
    UA_Variant_setScalar(&params[0].value, &enabled, &UA_TYPES[UA_TYPES_BOOLEAN]);
    params[1].key = UA_QUALIFIEDNAME(0, "announce");
    UA_Variant_setScalar(&params[1].value, &enabled, &UA_TYPES[UA_TYPES_BOOLEAN]);
    params[2].key = UA_QUALIFIEDNAME(0, "query-presence");
    UA_Variant_setScalar(&params[2].value, &enabled, &UA_TYPES[UA_TYPES_BOOLEAN]);
    params[3].key = UA_QUALIFIEDNAME(0, "query-details");
    UA_Variant_setScalar(&params[3].value, &enabled, &UA_TYPES[UA_TYPES_BOOLEAN]);
    params[4].key = UA_QUALIFIEDNAME(0, "query-interval");
    UA_Variant_setScalar(&params[4].value, &queryInterval, &UA_TYPES[UA_TYPES_UINT32]);
    params[5].key = UA_QUALIFIEDNAME(0, "interface");
    UA_Variant_setScalar(&params[5].value, &interface, &UA_TYPES[UA_TYPES_STRING]);
    UA_KeyValueMap paramsMap;
    paramsMap.map = params;
    paramsMap.mapSize = lds.mdnsInterface ? 6 : 5;

#ifdef UA_ENABLE_DRIVER_MDNS_AVAHI
    UA_MdnsDriver *mdns = UA_MdnsDriver_Avahi(paramsMap);
#else
    UA_MdnsDriver *mdns = UA_MdnsDriver_Mdnsd(paramsMap);
#endif
    if(!mdns)
        return UA_STATUSCODE_BADOUTOFMEMORY;
    UA_StatusCode res = UA_Server_addDriver(server, &mdns->drv);
    if(res != UA_STATUSCODE_GOOD)
        mdns->drv.free(&mdns->drv);
    return res;
}

/* Announce the LDS itself with the capability "LDS" */
static UA_StatusCode
announceSelf(UA_Server *server) {
    char name[300], url[300];
    snprintf(name, sizeof(name), "SampleLDS-%s", lds.hostname);
    snprintf(url, sizeof(url), "opc.tcp://%s:%u", lds.hostname, (unsigned)lds.port);
    UA_String capability = UA_STRING("LDS");
    UA_ServerOnNetwork son;
    UA_ServerOnNetwork_init(&son);
    son.serverName = UA_STRING(name);
    son.discoveryUrl = UA_STRING(url);
    son.serverCapabilities = &capability;
    son.serverCapabilitiesSize = 1;
    return UA_Server_registerServerOnNetwork(server, &son, UA_KEYVALUEMAP_NULL);
}
#endif /* LDS_MDNS */

static void
checkStep(UA_Server *server, const char *step, UA_StatusCode res) {
    if(res != UA_STATUSCODE_GOOD)
        UA_LOG_WARNING(UA_Server_getConfig(server)->logging, UA_LOGCATEGORY_APPLICATION,
                       "%s: %s", step, UA_StatusCode_name(res));
}

int main(int argc, char **argv) {
    lds.hostname = sample_systemHostname();
    if(!sample_parseOptions(argc, argv, options, sizeof(options) / sizeof(options[0])))
        return EXIT_FAILURE;
    /* The cleanup runs every ten seconds */
    if(lds.cleanupTimeout > 0 && lds.cleanupTimeout < 10)
        lds.cleanupTimeout = 10;

    if(lds.createCertificates) {
#ifdef UA_ENABLE_ENCRYPTION
        UA_Logger *logger = UA_Log_Stdout_new(lds.logLevel);
        UA_ByteString cert = UA_BYTESTRING_NULL, key = UA_BYTESTRING_NULL;
        UA_StatusCode res = loadCertificate(logger, &cert, &key);
        if(res == UA_STATUSCODE_GOOD)
            printf("%s/ApplCerts/own/certs/sample_lds_rsa.der\n", lds.pkiDir);
        UA_ByteString_memZero(&key);
        UA_ByteString_clear(&key);
        UA_ByteString_clear(&cert);
        logger->clear(logger);
        return res == UA_STATUSCODE_GOOD ? EXIT_SUCCESS : EXIT_FAILURE;
#else
        fprintf(stderr, "Built without encryption. There is no certificate.\n");
        return EXIT_FAILURE;
#endif
    }

    if(sample_portInUse(lds.port)) {
        fprintf(stderr, "Port %u is already in use by another server\n",
                (unsigned)lds.port);
        return EXIT_FAILURE;
    }

    signal(SIGINT, stopHandler);
    signal(SIGTERM, stopHandler);

    UA_ServerConfig config;
    memset(&config, 0, sizeof(UA_ServerConfig));
    config.logging = UA_Log_Stdout_new(lds.logLevel);
#ifdef UA_ENABLE_ENCRYPTION
    UA_StatusCode res = configureSecurity(&config);
#else
    UA_LOG_WARNING(config.logging, UA_LOGCATEGORY_APPLICATION,
                   "Built without encryption. Only SecurityPolicy#None is offered.");
    UA_StatusCode res = UA_ServerConfig_setMinimal(&config, lds.port, NULL);
#endif
    /* One set of UserTokenPolicies. The server copies all of them into every
     * Endpoint and replaces their SecurityPolicy URI. With NULL every Endpoint
     * would list each UserTokenPolicy once per SecurityPolicy. */
    if(res == UA_STATUSCODE_GOOD) {
        const UA_String *utpUri =
            &config.securityPolicies[config.securityPoliciesSize - 1].policyUri;
#ifdef UA_ENABLE_DRIVER_GDS_RECEIVER
        res = UA_AccessControl_default(&config, true, utpUri,
                                       sizeof(ldsLogins) / sizeof(ldsLogins[0]),
                                       ldsLogins);
# ifdef UA_ENABLE_RBAC
        /* Nodes without RolePermissions stay accessible for everybody */
        config.allPermissionsForAnonymous = true;
# endif
#else
        res = UA_AccessControl_default(&config, true, utpUri, 0, NULL);
#endif
    }
    if(res != UA_STATUSCODE_GOOD) {
        UA_LOG_FATAL(config.logging, UA_LOGCATEGORY_APPLICATION,
                     "Could not configure the LDS: %s", UA_StatusCode_name(res));
        UA_ServerConfig_clear(&config);
        return EXIT_FAILURE;
    }

    /* The application type makes this a Discovery Server */
    config.applicationDescription.applicationType = UA_APPLICATIONTYPE_DISCOVERYSERVER;
    UA_String_clear(&config.applicationDescription.applicationUri);
    config.applicationDescription.applicationUri = UA_STRING_ALLOC(lds.applicationUri);
    UA_String_clear(&config.applicationDescription.productUri);
    config.applicationDescription.productUri = UA_STRING_ALLOC(LDS_PRODUCT_URI);
    UA_LocalizedText_clear(&config.applicationDescription.applicationName);
    config.applicationDescription.applicationName =
        UA_LOCALIZEDTEXT_ALLOC("en-US", LDS_APPLICATION_NAME);
    sample_addDiscoveryUrls(&config, lds.dnsNames, lds.dnsNamesSize, lds.port);
    config.registeredServersEnabled = true;
    config.registeredServerCleanupTimeout = lds.cleanupTimeout;
#ifdef LDS_MDNS
    config.serversOnNetworkEnabled = lds.mdns;
#endif

    UA_Server *server = UA_Server_newWithConfig(&config);
    if(!server)
        return EXIT_FAILURE;

    checkStep(server, "DI companion specification", sample_loadDI(server));
#ifdef UA_ENABLE_DRIVER_GDS_RECEIVER
# ifdef UA_ENABLE_RBAC
    checkStep(server, "SecurityAdmin mapping", configureSecurityAdmin(server));
# endif
    checkStep(server, "GDS Receiver", addGdsReceiver(server));
#endif
#ifdef LDS_MDNS
    if(lds.mdns)
        checkStep(server, "mDNS driver", addMdnsDriver(server));
#else
    if(lds.mdns)
        UA_LOG_WARNING(UA_Server_getConfig(server)->logging, UA_LOGCATEGORY_APPLICATION,
                       "Built without multicast discovery. --mdns is ignored.");
#endif

    res = UA_Server_run_startup(server);
    if(res != UA_STATUSCODE_GOOD) {
        UA_Server_delete(server);
        return EXIT_FAILURE;
    }
#ifdef LDS_MDNS
    if(lds.mdns)
        checkStep(server, "mDNS announcement", announceSelf(server));
#endif

    UA_LOG_INFO(UA_Server_getConfig(server)->logging, UA_LOGCATEGORY_APPLICATION,
                "%s running on opc.tcp://%s:%u", LDS_APPLICATION_NAME, lds.hostname,
                (unsigned)lds.port);
    while(running)
        UA_Server_run_iterate(server, true);

    res = UA_Server_run_shutdown(server);
    UA_Server_delete(server);
    return res == UA_STATUSCODE_GOOD ? EXIT_SUCCESS : EXIT_FAILURE;
}
