/* This work is licensed under a Creative Commons CCZero 1.0 Universal License.
 * See http://creativecommons.org/publicdomain/zero/1.0/ for more information. */

/**
 * Sample Local Discovery Server
 * -----------------------------
 * A Local Discovery Server (LDS, OPC UA Part 12) on port 4840 for the sample
 * server. Servers register with RegisterServer2 / RegisterServer. Clients find
 * them with FindServers and then call GetEndpoints on the returned
 * DiscoveryUrls.
 *
 * - SecurityPolicies None, Basic256Sha256, Aes128_Sha256_RsaOaep and
 *   Aes256_Sha256_RsaPss with an RSA certificate that is created at the first
 *   start in the PKI directory (default ./pki_lds).
 * - The certificates of registering servers are checked against the trust list
 *   in <pki>/ApplCerts. --trust <cert> adds a certificate to the trust list,
 *   --trust-all accepts every certificate.
 * - Servers that do not re-register within the cleanup timeout are removed.
 * - GDS PushManagement (ServerConfiguration, TrustLists) for the user admin
 *   (password admin, Role SecurityAdmin) over an encrypted SecureChannel. A
 *   pushed certificate is stored in the PKI directory.
 * - With --gds-pull the LDS pulls its certificate and the trust list (the
 *   CA of the GDS, so that registering servers with a GDS certificate are
 *   accepted) from a GDS.
 * - With --mdns the LDS announces itself via multicast DNS (capability "LDS")
 *   and the registered servers (LDS-ME), and lists the servers discovered on
 *   the network in FindServersOnNetwork.
 *
 * See README.md for the interplay with the sample server. */

#include <open62541/plugin/accesscontrol_default.h>
#include <open62541/plugin/certificategroup_default.h>
#include <open62541/plugin/log_stdout.h>
#include <open62541/server.h>
#include <open62541/server_config_default.h>

#if defined(UA_ENABLE_DRIVER_MDNS_MDNSD) || defined(UA_ENABLE_DRIVER_MDNS_AVAHI)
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
    SampleGdsPull gdsPull;
} lds;

static volatile UA_Boolean running = true;

static void
stopHandler(int sig) {
    (void)sig;
    running = false;
}

static void
usage(const char *program) {
    printf("Usage: %s [options]\n"
           "\n"
           "  --port <port>             TCP port (default 4840)\n"
           "  --hostname <name>         Host name in the certificate (default: system)\n"
           "  --dns-name <name>         Additional DNS name (e.g. the FQDN) in the\n"
           "                            certificate and the DiscoveryUrls; can be repeated\n"
           "  --app-uri <uri>           ApplicationUri (default " LDS_APPLICATION_URI ")\n"
           "  --log-level <level>       trace|debug|info|warning|error|fatal (default info)\n"
           "  --pki <dir>               PKI directory (default ./pki_lds)\n"
           "  --trust <cert>            Trust the certificate of a registering server\n"
           "                            (can be repeated)\n"
           "  --trust-all               Accept every certificate\n"
           "  --create-certificates     Create the application certificate and exit\n"
           "  --cleanup-timeout <s>     Remove servers that did not re-register within\n"
           "                            the timeout, 0 = never (default 3600)\n"
           "  --mdns                    Announce the LDS and the registered servers over\n"
           "                            multicast DNS and list the discovered servers (LDS-ME)\n"
           "  --mdns-interface <if>     Network interface for mDNS\n"
           "  --gds-pull <url>          Pull the certificate and the trust list from the GDS\n"
           "  --gds-pull-app-id <id>    ApplicationId of the registration at the GDS\n"
           "                            (NodeId with the GDS namespace index, ns=4;g=...)\n"
           "  --gds-pull-group <id>     CertificateGroup at the GDS (default "
           SAMPLE_GDS_PULL_DEFAULT_GROUP ")\n"
           "  --gds-pull-username <name> --gds-pull-password <password> Login at the GDS\n"
           "  --gds-pull-interval <s>   Pull interval (default 300)\n"
           "  --help                    Show this help\n",
           program);
}

static UA_Boolean
parseArgs(int argc, char **argv) {
    for(int i = 1; i < argc; i++) {
        const char *arg = argv[i];
        const char *value = (i + 1 < argc) ? argv[i + 1] : NULL;
        if(strcmp(arg, "--help") == 0 || strcmp(arg, "-h") == 0) {
            usage(argv[0]);
            exit(EXIT_SUCCESS);
        } else if(strcmp(arg, "--trust-all") == 0) {
            lds.trustAll = true;
            continue;
        } else if(strcmp(arg, "--mdns") == 0) {
            lds.mdns = true;
            continue;
        } else if(strcmp(arg, "--create-certificates") == 0) {
            lds.createCertificates = true;
            continue;
        }

        if(!value) {
            fprintf(stderr, "Unknown option or missing value: %s\n", arg);
            return false;
        }
        i++;
        if(strcmp(arg, "--port") == 0) {
            lds.port = (UA_UInt16)atoi(value);
        } else if(strcmp(arg, "--hostname") == 0) {
            lds.hostname = value;
        } else if(strcmp(arg, "--dns-name") == 0) {
            if(lds.dnsNamesSize == SAMPLE_MAX_DNS_NAMES) {
                fprintf(stderr, "At most %d --dns-name names\n", SAMPLE_MAX_DNS_NAMES);
                return false;
            }
            lds.dnsNames[lds.dnsNamesSize++] = value;
        } else if(strcmp(arg, "--app-uri") == 0) {
            lds.applicationUri = value;
        } else if(strcmp(arg, "--log-level") == 0) {
            if(!sample_parseLogLevel(value, &lds.logLevel)) {
                fprintf(stderr, "Unknown log level: %s\n", value);
                return false;
            }
        } else if(strcmp(arg, "--pki") == 0) {
            lds.pkiDir = value;
        } else if(strcmp(arg, "--trust") == 0) {
            if(lds.trustSize == LDS_MAX_TRUST) {
                fprintf(stderr, "At most %d --trust certificates\n", LDS_MAX_TRUST);
                return false;
            }
            lds.trust[lds.trustSize++] = value;
        } else if(strcmp(arg, "--cleanup-timeout") == 0) {
            lds.cleanupTimeout = (UA_UInt32)atoi(value);
        } else if(strcmp(arg, "--mdns-interface") == 0) {
            lds.mdnsInterface = value;
        } else if(strcmp(arg, "--gds-pull") == 0) {
            lds.gdsPull.url = value;
        } else if(strcmp(arg, "--gds-pull-app-id") == 0) {
            lds.gdsPull.appId = value;
        } else if(strcmp(arg, "--gds-pull-group") == 0) {
            lds.gdsPull.group = value;
        } else if(strcmp(arg, "--gds-pull-username") == 0) {
            lds.gdsPull.username = value;
        } else if(strcmp(arg, "--gds-pull-password") == 0) {
            lds.gdsPull.password = value;
        } else if(strcmp(arg, "--gds-pull-interval") == 0) {
            lds.gdsPull.interval = atof(value);
        } else {
            fprintf(stderr, "Unknown option: %s\n", arg);
            return false;
        }
    }
    /* The cleanup runs every ten seconds */
    if(lds.cleanupTimeout > 0 && lds.cleanupTimeout < 10)
        lds.cleanupTimeout = 10;
    return true;
}

/**
 * Security
 * ^^^^^^^^ */

#ifdef UA_ENABLE_ENCRYPTION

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
    /* Allow large trust lists, as in the sample server. The trust list of a
     * GDS (pull or push) at an IOP is larger than the default of 64 KiB. */
    config->maxTrustListSize = 4 * 1024 * 1024;
    config->maxRejectedListSize = 1000;
    UA_KeyValuePair params[2];
    params[0].key = UA_QUALIFIEDNAME(0, "max-trust-listsize");
    UA_Variant_setScalar(&params[0].value, &config->maxTrustListSize,
                         &UA_TYPES[UA_TYPES_UINT32]);
    params[1].key = UA_QUALIFIEDNAME(0, "max-rejected-listsize");
    UA_Variant_setScalar(&params[1].value, &config->maxRejectedListSize,
                         &UA_TYPES[UA_TYPES_UINT32]);
    UA_KeyValueMap paramsMap = {2, params};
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
    res = sample_loadOrCreateCertificate(lds.pkiDir, "sample_lds_rsa", NULL,
                                         lds.applicationUri, LDS_APPLICATION_NAME,
                                         lds.hostname, lds.dnsNames, lds.dnsNamesSize,
                                         config->logging, &cert, &key);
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
 * ^^^^^^^^^^^^^^^^^^^^^^
 * An LDS-ME announces the servers that registered (Part 12). open62541 stores
 * the registrations but does not publish them over mDNS. The RegisterServer
 * notification only queues the change. A delayed callback then updates the
 * ServerOnNetwork table outside of the RegisterServer Service, and the mDNS
 * driver announces or retracts the records.
 *
 * The mDNS name is the MdnsServerName of the RegisterServer2 request, else
 * the first ServerName. It has to be 1..63 characters long. The first
 * opc.tcp DiscoveryUrl is announced. */

#if defined(UA_ENABLE_DRIVER_MDNS_MDNSD) || defined(UA_ENABLE_DRIVER_MDNS_AVAHI)

#define MDNS_MAX_RECORDS 64

typedef struct MdnsUpdate {
    struct MdnsUpdate *next;
    UA_Boolean removed;
    UA_String serverUri;
    UA_String name;
    UA_String url;
    size_t capabilitiesSize;
    UA_String *capabilities;
} MdnsUpdate;

static struct {
    MdnsUpdate *head;
    MdnsUpdate *tail;
    UA_Boolean scheduled;
    UA_Boolean stopping;
    UA_DelayedCallback dc;
    struct {
        UA_String serverUri;
        UA_String name;
        UA_String url;
    } records[MDNS_MAX_RECORDS];
    size_t recordsSize;
} mdnsBridge;

static void
freeMdnsUpdate(MdnsUpdate *u) {
    UA_String_clear(&u->serverUri);
    UA_String_clear(&u->name);
    UA_String_clear(&u->url);
    UA_Array_delete(u->capabilities, u->capabilitiesSize, &UA_TYPES[UA_TYPES_STRING]);
    UA_free(u);
}

static void
removeMdnsRecord(size_t i) {
    UA_String_clear(&mdnsBridge.records[i].serverUri);
    UA_String_clear(&mdnsBridge.records[i].name);
    UA_String_clear(&mdnsBridge.records[i].url);
    mdnsBridge.recordsSize--;
    if(i < mdnsBridge.recordsSize)
        mdnsBridge.records[i] = mdnsBridge.records[mdnsBridge.recordsSize];
}

static void
applyMdnsUpdate(UA_Server *server, const MdnsUpdate *u) {
    const UA_Logger *logger = UA_Server_getConfig(server)->logging;
    size_t i = 0;
    for(; i < mdnsBridge.recordsSize; i++) {
        if(UA_String_equal(&mdnsBridge.records[i].serverUri, &u->serverUri))
            break;
    }
    if(i < mdnsBridge.recordsSize) {
        /* A re-registration without changes keeps the record */
        if(!u->removed && UA_String_equal(&mdnsBridge.records[i].name, &u->name) &&
           UA_String_equal(&mdnsBridge.records[i].url, &u->url))
            return;
        UA_Server_deregisterServerOnNetwork(server, mdnsBridge.records[i].name);
        UA_LOG_INFO(logger, UA_LOGCATEGORY_DISCOVERY, "mDNS: retracted %.*s",
                    (int)mdnsBridge.records[i].name.length,
                    (const char*)mdnsBridge.records[i].name.data);
        removeMdnsRecord(i);
    }
    if(u->removed)
        return;
    if(mdnsBridge.recordsSize == MDNS_MAX_RECORDS) {
        UA_LOG_WARNING(logger, UA_LOGCATEGORY_DISCOVERY,
                       "mDNS: more than %d registered servers, not announced",
                       MDNS_MAX_RECORDS);
        return;
    }

    UA_ServerOnNetwork son;
    UA_ServerOnNetwork_init(&son);
    son.serverName = u->name;
    son.discoveryUrl = u->url;
    son.serverCapabilities = u->capabilities;
    son.serverCapabilitiesSize = u->capabilitiesSize;
    UA_StatusCode res = UA_Server_registerServerOnNetwork(server, &son, UA_KEYVALUEMAP_NULL);
    if(res != UA_STATUSCODE_GOOD) {
        UA_LOG_WARNING(logger, UA_LOGCATEGORY_DISCOVERY, "mDNS: announcing %.*s failed: %s",
                       (int)u->name.length, (const char*)u->name.data,
                       UA_StatusCode_name(res));
        return;
    }
    size_t n = mdnsBridge.recordsSize++;
    UA_String_copy(&u->serverUri, &mdnsBridge.records[n].serverUri);
    UA_String_copy(&u->name, &mdnsBridge.records[n].name);
    UA_String_copy(&u->url, &mdnsBridge.records[n].url);
    UA_LOG_INFO(logger, UA_LOGCATEGORY_DISCOVERY, "mDNS: announcing %.*s at %.*s",
                (int)u->name.length, (const char*)u->name.data,
                (int)u->url.length, (const char*)u->url.data);
}

static void
drainMdnsUpdates(void *application, void *context) {
    (void)context;
    mdnsBridge.scheduled = false;
    while(mdnsBridge.head) {
        MdnsUpdate *u = mdnsBridge.head;
        mdnsBridge.head = u->next;
        if(!mdnsBridge.head)
            mdnsBridge.tail = NULL;
        if(!mdnsBridge.stopping)
            applyMdnsUpdate((UA_Server*)application, u);
        freeMdnsUpdate(u);
    }
}

static const UA_MdnsDiscoveryConfiguration *
findMdnsConfiguration(const UA_KeyValueMap *payload) {
    const UA_Variant *configs =
        UA_KeyValueMap_get(payload, UA_QUALIFIEDNAME(0, "discovery-configuration"));
    if(!configs || configs->type != &UA_TYPES[UA_TYPES_EXTENSIONOBJECT])
        return NULL;
    const UA_ExtensionObject *eo = (const UA_ExtensionObject*)configs->data;
    for(size_t i = 0; i < configs->arrayLength; i++) {
        if(UA_ExtensionObject_hasDecodedType(&eo[i],
                                             &UA_TYPES[UA_TYPES_MDNSDISCOVERYCONFIGURATION]))
            return (const UA_MdnsDiscoveryConfiguration*)eo[i].content.decoded.data;
    }
    return NULL;
}

static void
queueMdnsUpdate(UA_Server *server, const UA_RegisteredServer *rs,
                const UA_KeyValueMap *payload, UA_Boolean removed) {
    MdnsUpdate *u = (MdnsUpdate*)UA_calloc(1, sizeof(MdnsUpdate));
    if(!u)
        return;
    u->removed = removed;
    UA_StatusCode res = UA_String_copy(&rs->serverUri, &u->serverUri);
    if(!removed) {
        const UA_MdnsDiscoveryConfiguration *mdns = findMdnsConfiguration(payload);
        if(mdns && mdns->mdnsServerName.length > 0)
            res |= UA_String_copy(&mdns->mdnsServerName, &u->name);
        else if(rs->serverNamesSize > 0)
            res |= UA_String_copy(&rs->serverNames[0].text, &u->name);
        if(mdns && mdns->serverCapabilitiesSize > 0) {
            res |= UA_Array_copy(mdns->serverCapabilities, mdns->serverCapabilitiesSize,
                                 (void**)&u->capabilities, &UA_TYPES[UA_TYPES_STRING]);
            if(res == UA_STATUSCODE_GOOD)
                u->capabilitiesSize = mdns->serverCapabilitiesSize;
        }
        const UA_String prefix = UA_STRING_STATIC("opc.tcp://");
        for(size_t i = 0; i < rs->discoveryUrlsSize; i++) {
            const UA_String *url = &rs->discoveryUrls[i];
            if(url->length > prefix.length &&
               memcmp(url->data, prefix.data, prefix.length) == 0) {
                res |= UA_String_copy(url, &u->url);
                break;
            }
        }
        if(res == UA_STATUSCODE_GOOD &&
           (u->name.length == 0 || u->name.length > 63 || u->url.length == 0)) {
            UA_LOG_WARNING(UA_Server_getConfig(server)->logging, UA_LOGCATEGORY_DISCOVERY,
                           "mDNS: %.*s has no valid name or opc.tcp DiscoveryUrl, "
                           "not announced", (int)rs->serverUri.length,
                           (const char*)rs->serverUri.data);
            res = UA_STATUSCODE_BADINVALIDARGUMENT;
        }
    }
    if(res != UA_STATUSCODE_GOOD) {
        freeMdnsUpdate(u);
        return;
    }

    if(mdnsBridge.tail)
        mdnsBridge.tail->next = u;
    else
        mdnsBridge.head = u;
    mdnsBridge.tail = u;
    if(!mdnsBridge.scheduled) {
        mdnsBridge.scheduled = true;
        mdnsBridge.dc.callback = drainMdnsUpdates;
        mdnsBridge.dc.application = server;
        mdnsBridge.dc.context = NULL;
        UA_EventLoop *el = UA_Server_getConfig(server)->eventLoop;
        el->addDelayedCallback(el, &mdnsBridge.dc);
    }
}

static void
clearMdnsBridge(void) {
    mdnsBridge.stopping = true;
    drainMdnsUpdates(NULL, NULL);
    while(mdnsBridge.recordsSize > 0)
        removeMdnsRecord(mdnsBridge.recordsSize - 1);
}

#endif /* mDNS driver */

/**
 * Registered Servers
 * ^^^^^^^^^^^^^^^^^^
 * Log the registrations. Re-registrations are logged at the debug level. */

static void
discoveryNotification(UA_Server *server, UA_ApplicationNotificationType type,
                      const UA_KeyValueMap payload) {
    if(type != UA_APPLICATIONNOTIFICATIONTYPE_DISCOVERY_REGISTERSERVER)
        return;
    const UA_RegisteredServer *rs = (const UA_RegisteredServer*)
        UA_KeyValueMap_getScalar(&payload, UA_QUALIFIEDNAME(0, "registered-server"),
                                 &UA_TYPES[UA_TYPES_REGISTEREDSERVER]);
    const UA_Boolean *added = (const UA_Boolean*)
        UA_KeyValueMap_getScalar(&payload, UA_QUALIFIEDNAME(0, "server-added"),
                                 &UA_TYPES[UA_TYPES_BOOLEAN]);
    const UA_Boolean *removed = (const UA_Boolean*)
        UA_KeyValueMap_getScalar(&payload, UA_QUALIFIEDNAME(0, "server-removed"),
                                 &UA_TYPES[UA_TYPES_BOOLEAN]);
    if(!rs)
        return;
    UA_String url = (rs->discoveryUrlsSize > 0) ? rs->discoveryUrls[0] : UA_STRING_NULL;
    const UA_Logger *logger = UA_Server_getConfig(server)->logging;
    if(removed && *removed)
        UA_LOG_INFO(logger, UA_LOGCATEGORY_DISCOVERY, "Server removed: %.*s",
                    (int)rs->serverUri.length, (const char*)rs->serverUri.data);
    else if(added && *added)
        UA_LOG_INFO(logger, UA_LOGCATEGORY_DISCOVERY, "Server registered: %.*s at %.*s",
                    (int)rs->serverUri.length, (const char*)rs->serverUri.data,
                    (int)url.length, (const char*)url.data);
    else
        UA_LOG_DEBUG(logger, UA_LOGCATEGORY_DISCOVERY, "Server re-registered: %.*s",
                     (int)rs->serverUri.length, (const char*)rs->serverUri.data);

#if defined(UA_ENABLE_DRIVER_MDNS_MDNSD) || defined(UA_ENABLE_DRIVER_MDNS_AVAHI)
    if(lds.mdns)
        queueMdnsUpdate(server, rs, &payload, removed && *removed);
#endif
}

/**
 * mDNS Driver
 * ^^^^^^^^^^^ */

#if defined(UA_ENABLE_DRIVER_MDNS_MDNSD) || defined(UA_ENABLE_DRIVER_MDNS_AVAHI)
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
#endif

int main(int argc, char **argv) {
    memset(&lds, 0, sizeof(lds));
    lds.port = 4840;
    lds.logLevel = UA_LOGLEVEL_INFO;
    lds.hostname = sample_systemHostname();
    lds.applicationUri = LDS_APPLICATION_URI;
    lds.pkiDir = "pki_lds";
    lds.cleanupTimeout = 60 * 60;
    lds.gdsPull.interval = 300.0;
    if(!parseArgs(argc, argv)) {
        usage(argv[0]);
        return EXIT_FAILURE;
    }

    if(lds.createCertificates) {
#ifdef UA_ENABLE_ENCRYPTION
        UA_Logger *logger = UA_Log_Stdout_new(lds.logLevel);
        UA_ByteString cert = UA_BYTESTRING_NULL, key = UA_BYTESTRING_NULL;
        UA_StatusCode res =
            sample_loadOrCreateCertificate(lds.pkiDir, "sample_lds_rsa", NULL,
                                           lds.applicationUri, LDS_APPLICATION_NAME,
                                           lds.hostname, lds.dnsNames, lds.dnsNamesSize,
                                           logger, &cert, &key);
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

    /* The default config would let the LDS share the port silently */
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
    config.discoveryNotificationCallback = discoveryNotification;
#if defined(UA_ENABLE_DRIVER_MDNS_MDNSD) || defined(UA_ENABLE_DRIVER_MDNS_AVAHI)
    config.serversOnNetworkEnabled = lds.mdns;
#endif

    UA_Server *server = UA_Server_newWithConfig(&config);
    if(!server)
        return EXIT_FAILURE;

    res = sample_loadDI(server);
    if(res != UA_STATUSCODE_GOOD)
        UA_LOG_WARNING(UA_Server_getConfig(server)->logging, UA_LOGCATEGORY_APPLICATION,
                       "Could not load the DI companion specification: %s",
                       UA_StatusCode_name(res));

#if defined(UA_ENABLE_DRIVER_GDS_RECEIVER) && defined(UA_ENABLE_RBAC)
    res = configureSecurityAdmin(server);
    if(res != UA_STATUSCODE_GOOD)
        UA_LOG_WARNING(UA_Server_getConfig(server)->logging, UA_LOGCATEGORY_APPLICATION,
                       "Could not map the user admin to the SecurityAdmin Role: %s",
                       UA_StatusCode_name(res));
#endif

#ifdef UA_ENABLE_DRIVER_GDS_RECEIVER
    res = addGdsReceiver(server);
    if(res != UA_STATUSCODE_GOOD)
        UA_LOG_WARNING(UA_Server_getConfig(server)->logging, UA_LOGCATEGORY_APPLICATION,
                       "Could not add the GDS Receiver: %s", UA_StatusCode_name(res));
#endif

#ifdef UA_ENABLE_ENCRYPTION
    /* GDS PullManagement with the stored (possibly pushed or pulled)
     * certificate as the client identity */
    if(lds.gdsPull.url) {
        UA_ByteString cert = UA_BYTESTRING_NULL, key = UA_BYTESTRING_NULL;
        res = sample_loadOrCreateCertificate(lds.pkiDir, "sample_lds_rsa", NULL,
                                             lds.applicationUri, LDS_APPLICATION_NAME,
                                             lds.hostname, lds.dnsNames,
                                             lds.dnsNamesSize,
                                             UA_Server_getConfig(server)->logging,
                                             &cert, &key);
        if(res == UA_STATUSCODE_GOOD)
            res = sample_startGdsPull(server, &lds.gdsPull, lds.pkiDir, &cert, &key);
        UA_ByteString_memZero(&key);
        UA_ByteString_clear(&key);
        UA_ByteString_clear(&cert);
        if(res != UA_STATUSCODE_GOOD)
            UA_LOG_WARNING(UA_Server_getConfig(server)->logging,
                           UA_LOGCATEGORY_APPLICATION,
                           "Could not add the GDS Pull driver: %s",
                           UA_StatusCode_name(res));
    }
#endif

#if defined(UA_ENABLE_DRIVER_MDNS_MDNSD) || defined(UA_ENABLE_DRIVER_MDNS_AVAHI)
    if(lds.mdns) {
        res = addMdnsDriver(server);
        if(res != UA_STATUSCODE_GOOD)
            UA_LOG_WARNING(UA_Server_getConfig(server)->logging, UA_LOGCATEGORY_APPLICATION,
                           "Could not add the mDNS driver: %s", UA_StatusCode_name(res));
    }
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

#if defined(UA_ENABLE_DRIVER_MDNS_MDNSD) || defined(UA_ENABLE_DRIVER_MDNS_AVAHI)
    if(lds.mdns) {
        res = announceSelf(server);
        if(res != UA_STATUSCODE_GOOD)
            UA_LOG_WARNING(UA_Server_getConfig(server)->logging, UA_LOGCATEGORY_APPLICATION,
                           "Could not announce the LDS: %s", UA_StatusCode_name(res));
    }
#endif

    UA_LOG_INFO(UA_Server_getConfig(server)->logging, UA_LOGCATEGORY_APPLICATION,
                "%s running on opc.tcp://%s:%u", LDS_APPLICATION_NAME, lds.hostname,
                (unsigned)lds.port);
    while(running)
        UA_Server_run_iterate(server, true);

#if defined(UA_ENABLE_DRIVER_MDNS_MDNSD) || defined(UA_ENABLE_DRIVER_MDNS_AVAHI)
    clearMdnsBridge();
#endif
    res = UA_Server_run_shutdown(server);
    UA_Server_delete(server);
    return res == UA_STATUSCODE_GOOD ? EXIT_SUCCESS : EXIT_FAILURE;
}
