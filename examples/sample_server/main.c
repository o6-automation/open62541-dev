/* This work is licensed under a Creative Commons CCZero 1.0 Universal License.
 * See http://creativecommons.org/publicdomain/zero/1.0/ for more information. */

/**
 * Sample Server for Interoperability Testing
 * ------------------------------------------
 * A server with the features of open62541 enabled that are relevant for OPC UA
 * interoperability (IOP) testing:
 *
 * - All SecurityPolicies incl. the ECC policies with a certificate per curve
 * - Anonymous, UserName and X509 user tokens, Role-Based Access Control
 * - GDS PushManagement (ServerConfiguration, TrustLists)
 * - Scalars, arrays and matrices of every built-in DataType, structures,
 *   enumerations and custom DataTypes (structure, optional fields, union)
 * - Simulated values, DataAccess Variables, Methods (incl. async)
 * - Events, Alarms & Conditions, historical access
 * - PubSub UADP publisher and subscriber with the PubSub information model and
 *   the file based configuration (PubSubConfiguration2)
 * - File transfer (Part 20), LogObjects (Part 26)
 *
 * See README.md for the build options and the address space. */

#include <open62541/client_config_default.h>
#include <open62541/plugin/log_stdout.h>
#include <open62541/server.h>
#include <open62541/server_config_default.h>

#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef UA_ENABLE_HISTORIZING
# include <open62541/plugin/historydata/history_data_backend_memory.h>
# include <open62541/plugin/historydata/history_database_default.h>
#endif

#include "sample_server.h"
#include "sample_util.h"

SampleServer sample;

static volatile UA_Boolean running = true;

static void
stopHandler(int sig) {
    (void)sig;
    running = false;
}

/**
 * Command Line
 * ^^^^^^^^^^^^ */

static void
usage(const char *program) {
    printf("Usage: %s [options]\n"
           "\n"
           "Server:\n"
           "  --port <port>             TCP port (default 4841)\n"
           "  --hostname <name>         Host name in the certificates (default: system)\n"
           "  --dns-name <name>         Additional DNS name (e.g. the FQDN) in the\n"
           "                            certificates and the DiscoveryUrls; can be repeated\n"
           "  --app-uri <uri>           ApplicationUri (default " SAMPLE_APPLICATION_URI ")\n"
           "  --log-level <level>       trace|debug|info|warning|error|fatal (default info)\n"
           "\n"
           "Security:\n"
           "  --pki <dir>               PKI directory with the own certificates and the\n"
           "                            trust lists (default ./pki)\n"
           "  --cert <file> --key <file> RSA application certificate and private key\n"
           "                            (default: created in the PKI directory)\n"
           "  --trust <cert>            Trust a certificate (client, LDS); can be repeated\n"
           "  --trust-all               Accept every client, user and LDS certificate\n"
           "  --create-certificates     Create the application certificates and exit\n"
           "  --no-none                 No SecurityPolicy#None Endpoint\n"
           "  --deprecated              Also offer Basic128Rsa15 and Basic256\n"
           "  --allow-none-password     Accept UserName tokens on unencrypted channels\n"
           "\n"
           "PubSub:\n"
           "  --no-pubsub               Disable PubSub\n"
           "  --pubsub-url <url>        opc.udp:// or opc.eth:// address\n"
           "                            (default opc.udp://224.0.0.22:4840/)\n"
           "  --pubsub-interface <if>   Network interface for PubSub\n"
           "  --publisher-id <id>       UInt16 PublisherId (default 62541)\n"
           "  --subscribe-to <id>       PublisherId the DataSetReader listens to\n"
           "                            (default: the own PublisherId)\n"
           "  --publishing-interval <ms> PublishingInterval (default 1000)\n"
           "  --pubsub-config <file>    Load the PubSub configuration from the file and\n"
           "                            save it there on shutdown\n"
           "  --pubsub-eth <url>        Additional Layer 2 connection, e.g.\n"
           "                            opc.eth://01-00-5E-00-00-01 (needs CAP_NET_RAW)\n"
           "  --pubsub-eth-interface <if> Network interface of the Layer 2 connection\n"
           "  --mqtt-url <url>          Publish UADP and JSON to the MQTT broker\n"
           "                            (opc.mqtt://<host>:<port>)\n"
           "  --mqtt-username <name> --mqtt-password <password> Login at the broker\n"
           "  --mqtt-publisher-id <id>  String PublisherId for MQTT\n"
           "                            (default " SAMPLE_MQTT_PUBLISHER_ID ")\n"
           "  --mqtt-interval <ms>      PublishingInterval of the MQTT WriterGroups\n"
           "                            (default 5000, a broker is often shared)\n"
           "\n"
           "Other:\n"
           "  --files <dir>             Directory for the file transfer (default ./sample_files)\n"
           "  --simulation-interval <ms> Update interval of the dynamic values (default 1000)\n"
           "  --event-interval <ms>     Interval of the periodic events, 0 = off (default 5000)\n"
           "\n"
           "Discovery:\n"
           "  --lds <url>               Local Discovery Server to register at\n"
           "                            (default " SAMPLE_DEFAULT_LDS ")\n"
           "  --no-lds                  Do not register at an LDS\n"
           "  --lds-none                Register over SecurityPolicy#None instead of\n"
           "                            Basic256Sha256/SignAndEncrypt\n"
           "  --lds-interval <s>        Re-registration interval (default 60)\n"
           "\n"
           "GDS PullManagement:\n"
           "  --gds-pull <url>          Pull the certificate and the trust list from the GDS\n"
           "  --gds-pull-app-id <id>    ApplicationId of the registration at the GDS\n"
           "                            (NodeId with the GDS namespace index, ns=4;g=...)\n"
           "  --gds-pull-group <id>     CertificateGroup at the GDS (default ns=2;i=615,\n"
           "                            DefaultApplicationGroup)\n"
           "  --gds-pull-username <name> --gds-pull-password <password> Login at the GDS\n"
           "  --gds-pull-interval <s>   Pull interval (default 300)\n"
           "\n"
           "Other:\n"
           "  --reverse-connect <url>   Open a reverse connection to a client\n"
           "  --help                    Show this help\n",
           program);
}

static UA_Boolean
parseArgs(int argc, char **argv) {
    for(int i = 1; i < argc; i++) {
        const char *arg = argv[i];
        const char *value = (i + 1 < argc) ? argv[i + 1] : NULL;

        /* Flags */
        if(strcmp(arg, "--help") == 0 || strcmp(arg, "-h") == 0) {
            usage(argv[0]);
            exit(EXIT_SUCCESS);
        } else if(strcmp(arg, "--trust-all") == 0) {
            sample.trustAll = true;
            continue;
        } else if(strcmp(arg, "--create-certificates") == 0) {
            sample.createCertificates = true;
            continue;
        } else if(strcmp(arg, "--no-none") == 0) {
            sample.noNone = true;
            continue;
        } else if(strcmp(arg, "--deprecated") == 0) {
            sample.deprecated = true;
            continue;
        } else if(strcmp(arg, "--allow-none-password") == 0) {
            sample.allowNonePassword = true;
            continue;
        } else if(strcmp(arg, "--no-pubsub") == 0) {
            sample.pubsub = false;
            continue;
        } else if(strcmp(arg, "--no-lds") == 0) {
            sample.ldsUrl = NULL;
            continue;
        } else if(strcmp(arg, "--lds-none") == 0) {
            sample.ldsNone = true;
            continue;
        }

        /* Options with a value */
        if(!value) {
            fprintf(stderr, "Unknown option or missing value: %s\n", arg);
            return false;
        }
        i++;
        if(strcmp(arg, "--port") == 0) {
            sample.port = (UA_UInt16)atoi(value);
        } else if(strcmp(arg, "--hostname") == 0) {
            sample.hostname = value;
        } else if(strcmp(arg, "--dns-name") == 0) {
            if(sample.dnsNamesSize == SAMPLE_MAX_DNS_NAMES) {
                fprintf(stderr, "At most %d --dns-name names\n", SAMPLE_MAX_DNS_NAMES);
                return false;
            }
            sample.dnsNames[sample.dnsNamesSize++] = value;
        } else if(strcmp(arg, "--app-uri") == 0) {
            sample.applicationUri = value;
        } else if(strcmp(arg, "--log-level") == 0) {
            if(!sample_parseLogLevel(value, &sample.logLevel)) {
                fprintf(stderr, "Unknown log level: %s\n", value);
                return false;
            }
        } else if(strcmp(arg, "--pki") == 0) {
            sample.pkiDir = value;
        } else if(strcmp(arg, "--trust") == 0) {
            if(sample.trustSize == SAMPLE_MAX_TRUST) {
                fprintf(stderr, "At most %d --trust certificates\n", SAMPLE_MAX_TRUST);
                return false;
            }
            sample.trust[sample.trustSize++] = value;
        } else if(strcmp(arg, "--cert") == 0) {
            sample.certFile = value;
        } else if(strcmp(arg, "--key") == 0) {
            sample.keyFile = value;
        } else if(strcmp(arg, "--pubsub-url") == 0) {
            sample.pubsubUrl = value;
        } else if(strcmp(arg, "--pubsub-interface") == 0) {
            sample.pubsubInterface = value;
        } else if(strcmp(arg, "--publisher-id") == 0) {
            sample.publisherId = (UA_UInt16)atoi(value);
            sample.subscribePublisherId = sample.publisherId;
        } else if(strcmp(arg, "--subscribe-to") == 0) {
            sample.subscribePublisherId = (UA_UInt16)atoi(value);
        } else if(strcmp(arg, "--publishing-interval") == 0) {
            sample.publishingInterval = atof(value);
        } else if(strcmp(arg, "--pubsub-config") == 0) {
            sample.pubsubConfigFile = value;
        } else if(strcmp(arg, "--pubsub-eth") == 0) {
            sample.pubsubEthUrl = value;
        } else if(strcmp(arg, "--pubsub-eth-interface") == 0) {
            sample.pubsubEthInterface = value;
        } else if(strcmp(arg, "--mqtt-url") == 0) {
            sample.mqttUrl = value;
        } else if(strcmp(arg, "--mqtt-username") == 0) {
            sample.mqttUsername = value;
        } else if(strcmp(arg, "--mqtt-password") == 0) {
            sample.mqttPassword = value;
        } else if(strcmp(arg, "--mqtt-publisher-id") == 0) {
            sample.mqttPublisherId = value;
        } else if(strcmp(arg, "--mqtt-interval") == 0) {
            sample.mqttPublishingInterval = atof(value);
        } else if(strcmp(arg, "--files") == 0) {
            sample.filesDir = value;
        } else if(strcmp(arg, "--simulation-interval") == 0) {
            sample.simulationInterval = atof(value);
        } else if(strcmp(arg, "--event-interval") == 0) {
            sample.eventInterval = atof(value);
        } else if(strcmp(arg, "--lds") == 0) {
            sample.ldsUrl = value;
        } else if(strcmp(arg, "--lds-interval") == 0) {
            sample.ldsInterval = atof(value);
        } else if(strcmp(arg, "--reverse-connect") == 0) {
            sample.reverseUrl = value;
        } else if(strcmp(arg, "--gds-pull") == 0) {
            sample.gdsPull.url = value;
        } else if(strcmp(arg, "--gds-pull-app-id") == 0) {
            sample.gdsPull.appId = value;
        } else if(strcmp(arg, "--gds-pull-group") == 0) {
            sample.gdsPull.group = value;
        } else if(strcmp(arg, "--gds-pull-username") == 0) {
            sample.gdsPull.username = value;
        } else if(strcmp(arg, "--gds-pull-password") == 0) {
            sample.gdsPull.password = value;
        } else if(strcmp(arg, "--gds-pull-interval") == 0) {
            sample.gdsPull.interval = atof(value);
        } else {
            fprintf(stderr, "Unknown option: %s\n", arg);
            return false;
        }
    }

    if((sample.certFile == NULL) != (sample.keyFile == NULL)) {
        fprintf(stderr, "--cert and --key have to be used together\n");
        return false;
    }
    if(sample.simulationInterval < 10.0)
        sample.simulationInterval = 10.0;
    if(sample.publishingInterval < 1.0)
        sample.publishingInterval = 1.0;
    if(sample.mqttPublishingInterval < 1.0)
        sample.mqttPublishingInterval = 1.0;
    if(sample.ldsInterval < 1.0)
        sample.ldsInterval = 1.0;
    return true;
}

static void
setDefaults(void) {
    memset(&sample, 0, sizeof(sample));
    sample.port = SAMPLE_DEFAULT_PORT;
    sample.logLevel = UA_LOGLEVEL_INFO;
    sample.hostname = sample_systemHostname();
    sample.applicationUri = SAMPLE_APPLICATION_URI;
    sample.pkiDir = "pki";
    sample.filesDir = "sample_files";
    sample.pubsub = true;
    sample.pubsubUrl = "opc.udp://224.0.0.22:4840/";
    sample.publisherId = 62541;
    sample.subscribePublisherId = 62541;
    sample.publishingInterval = 1000.0;
    sample.mqttPublisherId = SAMPLE_MQTT_PUBLISHER_ID;
    sample.mqttPublishingInterval = 5000.0;
    sample.simulationInterval = 1000.0;
    sample.eventInterval = 5000.0;
    sample.ldsUrl = SAMPLE_DEFAULT_LDS;
    sample.ldsInterval = 60.0;
    sample.gdsPull.interval = 300.0;
}

/**
 * Server Configuration
 * ^^^^^^^^^^^^^^^^^^^^ */

static UA_StatusCode
configureServer(UA_ServerConfig *config) {
    config->logging = UA_Log_Stdout_new(sample.logLevel);

    /* Sets the basic configuration. Everything else is adjusted below. */
    UA_StatusCode res = sample_configureSecurity(config);
    if(res != UA_STATUSCODE_GOOD)
        return res;
    res = sample_configureUsers(config);
    if(res != UA_STATUSCODE_GOOD)
        return res;

    /* Application description. The ApplicationUri must match the
     * certificates. */
    UA_String_clear(&config->applicationDescription.applicationUri);
    config->applicationDescription.applicationUri = UA_STRING_ALLOC(sample.applicationUri);
    UA_String_clear(&config->applicationDescription.productUri);
    config->applicationDescription.productUri = UA_STRING_ALLOC(SAMPLE_PRODUCT_URI);
    UA_LocalizedText_clear(&config->applicationDescription.applicationName);
    config->applicationDescription.applicationName =
        UA_LOCALIZEDTEXT_ALLOC("en-US", SAMPLE_APPLICATION_NAME);

    /* The --dns-name URLs come before the URL with the system host name, which
     * the TCP layer adds at startup. They are registered at the LDS as well. */
    sample_addDiscoveryUrls(config, sample.dnsNames, sample.dnsNamesSize, sample.port);
    UA_String_clear(&config->buildInfo.productUri);
    config->buildInfo.productUri = UA_STRING_ALLOC(SAMPLE_PRODUCT_URI);
    UA_String_clear(&config->buildInfo.productName);
    config->buildInfo.productName = UA_STRING_ALLOC(SAMPLE_APPLICATION_NAME);

    /* Generous limits for many parallel test clients */
    config->maxSecureChannels = 200;
    config->maxSessions = 200;
#ifdef UA_ENABLE_SUBSCRIPTIONS
    config->publishingIntervalLimits.min = 10.0;
    config->samplingIntervalLimits.min = 10.0;
    config->queueSizeLimits.max = 10000;
#endif

#ifdef UA_ENABLE_AUDITING
    config->auditingEnabled = true;
#endif

#ifdef UA_ENABLE_HISTORIZING
    /* The gathering is owned by the database, the backend by the sample */
    sample.gathering = UA_HistoryDataGathering_Default(4);
    sample.historyBackend = UA_HistoryDataBackend_Memory(4, 1000);
    config->historyDatabase = UA_HistoryDatabase_default(sample.gathering);
    config->accessHistoryDataCapability = true;
    config->maxReturnDataValues = 0;
    config->insertDataCapability = true;
    config->replaceDataCapability = true;
    config->updateDataCapability = true;
    config->deleteRawCapability = true;
#endif

    return UA_STATUSCODE_GOOD;
}

/**
 * Information about the Sample Server
 * ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ */

static const char *features[] = {
#ifdef UA_ENABLE_ENCRYPTION_OPENSSL
    "Encryption (OpenSSL)",
#endif
#ifdef UA_ENABLE_ENCRYPTION_MBEDTLS
    "Encryption (mbedTLS)",
#endif
#ifdef UA_ENABLE_ENCRYPTION_LIBRESSL
    "Encryption (LibreSSL)",
#endif
#ifdef UA_ENABLE_RBAC
    "Role-Based Access Control",
#endif
#ifdef UA_ENABLE_DRIVER_GDS_RECEIVER
    "GDS PushManagement",
#endif
#ifdef UA_ENABLE_HISTORIZING
    "Historical Access",
#endif
    "DataAccess",
#ifdef UA_ENABLE_DRIVER_LOGOBJECT
    "LogObjects",
#endif
#ifdef UA_ENABLE_PUBSUB
    "PubSub UADP",
#endif
#ifdef UA_ENABLE_PUBSUB_INFORMATIONMODEL
    "PubSub Information Model",
#endif
#ifdef UA_ENABLE_PUBSUB_FILE_CONFIG
    "PubSub File Configuration (PubSubConfiguration2)",
#endif
#ifdef UA_ENABLE_DIAGNOSTICS
    "Diagnostics",
#endif
#ifdef UA_ENABLE_AUDITING
    "Auditing",
#endif
    "Discovery",
    "Events",
    "Alarms & Conditions",
    "Async Methods",
    "File Transfer"
};

static const char *users[] = {
    "Anonymous",
    "user1 / password",
    "user2 / password1",
    "admin / admin (SecurityAdmin, ConfigureAdmin)",
    "operator / operator (Operator)",
    "engineer / engineer (Engineer)",
    "supervisor / supervisor (Supervisor)",
    "observer / observer (Observer)",
    "X509 user certificates from the UserTokenCerts trust list"
};

static UA_StatusCode
addStringArray(const char *id, const char *name, const char **strings, size_t size) {
    UA_String *values = (UA_String*)UA_Array_new(size, &UA_TYPES[UA_TYPES_STRING]);
    if(!values)
        return UA_STATUSCODE_BADOUTOFMEMORY;
    for(size_t i = 0; i < size; i++)
        values[i] = UA_STRING_ALLOC(strings[i]);
    UA_VariableAttributes attr = UA_VariableAttributes_default;
    attr.displayName = UA_LOCALIZEDTEXT("en-US", (char*)(uintptr_t)name);
    attr.dataType = UA_TYPES[UA_TYPES_STRING].typeId;
    attr.valueRank = UA_VALUERANK_ONE_DIMENSION;
    UA_UInt32 dims[1] = {0};
    attr.arrayDimensions = dims;
    attr.arrayDimensionsSize = 1;
    attr.accessLevel = UA_ACCESSLEVELMASK_READ;
    UA_Variant_setArray(&attr.value, values, size, &UA_TYPES[UA_TYPES_STRING]);
    UA_StatusCode res =
        UA_Server_addVariableNode(sample.server, sampleId(id), sampleId("Info"),
                                  UA_NS0ID(ORGANIZES),
                                  UA_QUALIFIEDNAME(sample.ns, (char*)(uintptr_t)name),
                                  UA_NS0ID(BASEDATAVARIABLETYPE), attr, NULL, NULL);
    UA_Variant_clear(&attr.value);
    return res;
}

static UA_StatusCode
addInfoNodes(void) {
    UA_StatusCode res = sample_addFolder("Info", "Info", sampleId("SampleServer"));
    res |= addStringArray("Info.Features", "Features", features,
                          sizeof(features) / sizeof(features[0]));
    res |= addStringArray("Info.Users", "Users", users, sizeof(users) / sizeof(users[0]));
    return res;
}

/**
 * Discovery and Reverse Connect
 * ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ */

/* Register (or deregister) at the LDS. The registration is asynchronous, the
 * result is logged by the server. The LDS removes servers that do not
 * re-register within its cleanup timeout (default one hour). */
static void
registerAtLds(UA_Server *server, void *data) {
    const UA_Boolean deregister = (data != NULL);
    UA_ClientConfig cc;
    UA_StatusCode res = sample_configureDiscoveryClient(&cc);
    if(res != UA_STATUSCODE_GOOD) {
        UA_ClientConfig_clear(&cc);
        UA_LOG_WARNING(UA_Server_getConfig(server)->logging, UA_LOGCATEGORY_APPLICATION,
                       "Could not configure the LDS registration: %s",
                       UA_StatusCode_name(res));
        return;
    }
    const UA_String url = UA_STRING((char*)(uintptr_t)sample.ldsUrl);
    /* The client config is moved into the server */
    if(deregister)
        res = UA_Server_deregisterDiscovery(server, &cc, url);
    else
        res = UA_Server_registerDiscovery(server, &cc, url, UA_STRING_NULL);
    if(res != UA_STATUSCODE_GOOD)
        UA_LOG_WARNING(UA_Server_getConfig(server)->logging, UA_LOGCATEGORY_APPLICATION,
                       "%s at %s failed: %s", deregister ? "Deregistering" : "Registering",
                       sample.ldsUrl, UA_StatusCode_name(res));
}

/* Deregister and give the asynchronous request time to complete before the
 * server shuts down */
static void
deregisterAtLds(void) {
    static const int deregister = 1;
    registerAtLds(sample.server, (void*)(uintptr_t)&deregister);
    UA_DateTime end = UA_DateTime_nowMonotonic() + 2 * UA_DATETIME_SEC;
    while(UA_DateTime_nowMonotonic() < end)
        UA_Server_run_iterate(sample.server, false);
}

static void
reverseConnectState(UA_Server *server, UA_UInt64 handle,
                    UA_SecureChannelState state, void *context) {
    UA_LOG_INFO(UA_Server_getConfig(server)->logging, UA_LOGCATEGORY_APPLICATION,
                "Reverse connect to %s changed to state %d", sample.reverseUrl,
                (int)state);
}

/**
 * Main
 * ^^^^ */

static void
checkStep(const char *step, UA_StatusCode res) {
    if(res != UA_STATUSCODE_GOOD)
        UA_LOG_WARNING(UA_Server_getConfig(sample.server)->logging,
                       UA_LOGCATEGORY_APPLICATION, "%s: %s", step,
                       UA_StatusCode_name(res));
}

int main(int argc, char **argv) {
    setDefaults();
    if(!parseArgs(argc, argv)) {
        usage(argv[0]);
        return EXIT_FAILURE;
    }

    if(sample.createCertificates) {
        UA_Logger *logger = UA_Log_Stdout_new(sample.logLevel);
        UA_StatusCode res = sample_createCertificates(logger);
        logger->clear(logger);
        return res == UA_STATUSCODE_GOOD ? EXIT_SUCCESS : EXIT_FAILURE;
    }

    /* The default config would let the server share the port silently */
    if(sample_portInUse(sample.port)) {
        fprintf(stderr, "Port %u is already in use by another server\n",
                (unsigned)sample.port);
        return EXIT_FAILURE;
    }

    signal(SIGINT, stopHandler);
    signal(SIGTERM, stopHandler);

    UA_ServerConfig config;
    memset(&config, 0, sizeof(UA_ServerConfig));
    UA_StatusCode res = configureServer(&config);
    if(res != UA_STATUSCODE_GOOD) {
        UA_LOG_FATAL(config.logging ? config.logging : UA_Log_Stdout,
                     UA_LOGCATEGORY_APPLICATION,
                     "Could not configure the server: %s", UA_StatusCode_name(res));
        UA_ServerConfig_clear(&config);
        return EXIT_FAILURE;
    }

    /* The server takes over the config */
    sample.server = UA_Server_newWithConfig(&config);
    if(!sample.server)
        return EXIT_FAILURE;
    sample.ns = UA_Server_addNamespace(sample.server, SAMPLE_NAMESPACE_URI);

    /* After the sample namespace, so that it keeps the index 2 */
    checkStep("DI companion specification", sample_loadDI(sample.server));

    checkStep("Role mappings", sample_configureRoles(sample.server));

    /* Drivers are started by the server */
    checkStep("GDS Receiver", sample_addGdsReceiver());
    checkStep("GDS Pull", sample_addGdsPull());

    /* Information model */
    checkStep("SampleServer folder",
              sample_addFolder("SampleServer", "SampleServer", UA_NS0ID(OBJECTSFOLDER)));
    checkStep("Info", addInfoNodes());
    checkStep("Custom DataTypes", sample_addCustomDataTypes());
    checkStep("Static nodes", sample_addStaticNodes());
    checkStep("Dynamic nodes", sample_addDynamicNodes());
    checkStep("DataAccess nodes", sample_addDataAccessNodes());
    checkStep("Browse nodes", sample_addBrowseNodes());
    checkStep("Methods", sample_addMethods());
    checkStep("Events", sample_addEvents());
    checkStep("History", sample_addHistory());
    checkStep("LogObjects", sample_addLogObjects());
    checkStep("AccessControl nodes", sample_addAccessControlNodes());
    checkStep("PubSub", sample_addPubSub());

    res = UA_Server_run_startup(sample.server);
    if(res != UA_STATUSCODE_GOOD) {
        UA_LOG_FATAL(UA_Server_getConfig(sample.server)->logging,
                     UA_LOGCATEGORY_APPLICATION, "Could not start the server: %s",
                     UA_StatusCode_name(res));
        UA_Server_delete(sample.server);
        return EXIT_FAILURE;
    }

    /* Needs the started drivers */
    checkStep("Alarms", sample_addAlarms());
    checkStep("File transfer", sample_mountFileTransfer());
    checkStep("Enable PubSub", sample_startPubSub());
    sample_startSimulation();

    if(sample.ldsUrl) {
        UA_LOG_INFO(UA_Server_getConfig(sample.server)->logging,
                    UA_LOGCATEGORY_APPLICATION,
                    "Registering at the LDS %s every %.0f s", sample.ldsUrl,
                    sample.ldsInterval);
        registerAtLds(sample.server, NULL);
        UA_Server_addRepeatedCallback(sample.server, registerAtLds, NULL,
                                      sample.ldsInterval * 1000.0,
                                      &sample.discoveryCallbackId);
    }
    if(sample.reverseUrl)
        checkStep("Reverse connect",
                  UA_Server_addReverseConnect(sample.server,
                                              UA_STRING((char*)(uintptr_t)sample.reverseUrl),
                                              reverseConnectState, NULL, NULL));

    UA_LOG_INFO(UA_Server_getConfig(sample.server)->logging, UA_LOGCATEGORY_APPLICATION,
                "%s running on opc.tcp://%s:%u (namespace %u: %s)",
                SAMPLE_APPLICATION_NAME, sample.hostname, (unsigned)sample.port,
                (unsigned)sample.ns, SAMPLE_NAMESPACE_URI);

    while(running)
        UA_Server_run_iterate(sample.server, true);

    sample_savePubSub();
    if(sample.ldsUrl) {
        UA_Server_removeCallback(sample.server, sample.discoveryCallbackId);
        deregisterAtLds();
    }
    res = UA_Server_run_shutdown(sample.server);
    UA_Server_delete(sample.server);
#ifdef UA_ENABLE_HISTORIZING
    UA_HistoryDataBackend_Memory_clear(&sample.historyBackend);
#endif
    return res == UA_STATUSCODE_GOOD ? EXIT_SUCCESS : EXIT_FAILURE;
}
