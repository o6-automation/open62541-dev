/* This work is licensed under a Creative Commons CCZero 1.0 Universal License.
 * See http://creativecommons.org/publicdomain/zero/1.0/ for more information. */

/**
 * Sample Server for Interoperability Testing
 * ------------------------------------------
 * A server with the features of open62541 enabled that are relevant for OPC UA
 * interoperability (IOP) testing:
 *
 * - All SecurityPolicies incl. the ECC policies with a certificate per curve
 *   (security.c)
 * - Anonymous, UserName and X509 user tokens, Role-Based Access Control
 *   (security.c, extras.c)
 * - GDS PushManagement (ServerConfiguration, TrustLists) (security.c)
 * - Scalars, arrays and matrices of every built-in DataType, structures,
 *   enumerations and custom DataTypes, simulated values, DataAccess Variables
 *   (addressspace.c)
 * - Methods incl. an asynchronous one (methods.c)
 * - Events, Alarms & Conditions (events.c)
 * - Historical access, file transfer (Part 20) (extras.c)
 * - PubSub UADP over UDP, Ethernet and MQTT with the PubSub information model
 *   and the file based configuration (pubsub.c)
 * - Registration at a Local Discovery Server (sample_lds.c)
 *
 * Optional features follow the build options. Missing ones are compiled out
 * and reported in the log at startup. ``--help`` lists the command line
 * options. See README.md for the build and a tour of the address space. */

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

/* The defaults of the command line options */
SampleServer sample = {
    .port = SAMPLE_DEFAULT_PORT,
    .logLevel = UA_LOGLEVEL_INFO,
    .applicationUri = SAMPLE_APPLICATION_URI,
    .pkiDir = "pki",
    .filesDir = "sample_files",
    .pubsubUrl = "opc.udp://224.0.0.22:4840/",
    .publisherId = 62541,
    .publishingInterval = 1000.0,
    .mqttPublisherId = SAMPLE_MQTT_PUBLISHER_ID,
    .mqttPublishingInterval = 5000.0,
    .simulationInterval = 1000.0,
    .eventInterval = 5000.0,
    .ldsUrl = SAMPLE_DEFAULT_LDS,
    .ldsInterval = 60.0
};

static volatile UA_Boolean running = true;

static void
stopHandler(int sig) {
    (void)sig;
    running = false;
}

/**
 * Command Line
 * ^^^^^^^^^^^^ */

static const SampleOption options[] = {
    SAMPLE_SECTION("Server"),
    SAMPLE_OPTION("--port", "<port>", SAMPLE_OPT_UINT16, &sample.port,
                  "TCP port (default 4841)"),
    SAMPLE_OPTION("--hostname", "<name>", SAMPLE_OPT_STRING, &sample.hostname,
                  "Host name in the certificates (default: system)"),
    SAMPLE_LIST("--dns-name", "<name>", sample.dnsNames, &sample.dnsNamesSize,
                SAMPLE_MAX_DNS_NAMES, "Additional DNS name (e.g. the FQDN) in the\n"
                "certificates and the DiscoveryUrls, repeatable"),
    SAMPLE_OPTION("--app-uri", "<uri>", SAMPLE_OPT_STRING, &sample.applicationUri,
                  "ApplicationUri (default " SAMPLE_APPLICATION_URI ")"),
    SAMPLE_OPTION("--log-level", "<level>", SAMPLE_OPT_LOGLEVEL, &sample.logLevel,
                  "trace|debug|info|warning|error|fatal (default info)"),

    SAMPLE_SECTION("Security"),
    SAMPLE_OPTION("--pki", "<dir>", SAMPLE_OPT_STRING, &sample.pkiDir,
                  "Own certificates and trust lists (default ./pki)"),
    SAMPLE_OPTION("--cert", "<file>", SAMPLE_OPT_STRING, &sample.certFile,
                  "RSA application certificate, DER or PEM, with --key\n"
                  "(default: created in the PKI directory)"),
    SAMPLE_OPTION("--key", "<file>", SAMPLE_OPT_STRING, &sample.keyFile,
                  "Private key of --cert"),
    SAMPLE_LIST("--trust", "<cert>", sample.trust, &sample.trustSize, SAMPLE_MAX_TRUST,
                "Trust a certificate (client, LDS), repeatable"),
    SAMPLE_FLAG("--trust-all", &sample.trustAll,
                "Accept every client, user and LDS certificate"),
    SAMPLE_FLAG("--create-certificates", &sample.createCertificates,
                "Create the application certificates and exit"),
    SAMPLE_FLAG("--no-none", &sample.noNone, "No SecurityPolicy#None Endpoint"),
    SAMPLE_FLAG("--deprecated", &sample.deprecated,
                "Also offer Basic128Rsa15 and Basic256"),
    SAMPLE_FLAG("--allow-none-password", &sample.allowNonePassword,
                "Accept UserName tokens on unencrypted channels"),

    SAMPLE_SECTION("Discovery"),
    SAMPLE_OPTION("--lds", "<url>", SAMPLE_OPT_STRING, &sample.ldsUrl,
                  "LDS to register at (default " SAMPLE_DEFAULT_LDS ")"),
    SAMPLE_FLAG("--no-lds", &sample.noLds, "Do not register at an LDS"),
    SAMPLE_FLAG("--lds-none", &sample.ldsNone,
                "Register over SecurityPolicy#None instead of\n"
                "Basic256Sha256/SignAndEncrypt"),
    SAMPLE_OPTION("--lds-interval", "<s>", SAMPLE_OPT_DOUBLE, &sample.ldsInterval,
                  "Re-registration interval (default 60)"),
    SAMPLE_OPTION("--reverse-connect", "<url>", SAMPLE_OPT_STRING, &sample.reverseUrl,
                  "Open a reverse connection to a client"),

    SAMPLE_SECTION("PubSub"),
    SAMPLE_FLAG("--no-pubsub", &sample.noPubsub, "Disable PubSub"),
    SAMPLE_OPTION("--pubsub-url", "<url>", SAMPLE_OPT_STRING, &sample.pubsubUrl,
                  "opc.udp:// or opc.eth:// address\n"
                  "(default opc.udp://224.0.0.22:4840/)"),
    SAMPLE_OPTION("--pubsub-interface", "<if>", SAMPLE_OPT_STRING, &sample.pubsubInterface,
                  "Network interface of the connection"),
    SAMPLE_OPTION("--publisher-id", "<id>", SAMPLE_OPT_UINT16, &sample.publisherId,
                  "UInt16 PublisherId (default 62541)"),
    SAMPLE_OPTION("--subscribe-to", "<id>", SAMPLE_OPT_UINT16, &sample.subscribePublisherId,
                  "PublisherId of the DataSetReader (default: own)"),
    SAMPLE_OPTION("--publishing-interval", "<ms>", SAMPLE_OPT_DOUBLE,
                  &sample.publishingInterval, "PublishingInterval (default 1000)"),
    SAMPLE_OPTION("--pubsub-config", "<file>", SAMPLE_OPT_STRING, &sample.pubsubConfigFile,
                  "Load the PubSub configuration from the file,\n"
                  "save it there on shutdown"),
    SAMPLE_OPTION("--pubsub-eth", "<url>", SAMPLE_OPT_STRING, &sample.pubsubEthUrl,
                  "Additional Layer 2 connection, e.g.\n"
                  "opc.eth://01-00-5E-00-00-01 (needs CAP_NET_RAW)"),
    SAMPLE_OPTION("--pubsub-eth-interface", "<if>", SAMPLE_OPT_STRING,
                  &sample.pubsubEthInterface, "Network interface of --pubsub-eth"),
    SAMPLE_OPTION("--mqtt-url", "<url>", SAMPLE_OPT_STRING, &sample.mqttUrl,
                  "Publish UADP and JSON to opc.mqtt://<host>:<port>"),
    SAMPLE_OPTION("--mqtt-username", "<name>", SAMPLE_OPT_STRING, &sample.mqttUsername,
                  "Login at the broker"),
    SAMPLE_OPTION("--mqtt-password", "<password>", SAMPLE_OPT_STRING,
                  &sample.mqttPassword, "Password of --mqtt-username"),
    SAMPLE_OPTION("--mqtt-publisher-id", "<id>", SAMPLE_OPT_STRING, &sample.mqttPublisherId,
                  "String PublisherId (default " SAMPLE_MQTT_PUBLISHER_ID ")"),
    SAMPLE_OPTION("--mqtt-interval", "<ms>", SAMPLE_OPT_DOUBLE,
                  &sample.mqttPublishingInterval,
                  "PublishingInterval of the MQTT WriterGroups\n"
                  "(default 5000, a broker is often shared)"),

    SAMPLE_SECTION("Simulation"),
    SAMPLE_OPTION("--files", "<dir>", SAMPLE_OPT_STRING, &sample.filesDir,
                  "Directory of the file transfer (default ./sample_files)"),
    SAMPLE_OPTION("--simulation-interval", "<ms>", SAMPLE_OPT_DOUBLE,
                  &sample.simulationInterval, "Update of the dynamic values (default 1000)"),
    SAMPLE_OPTION("--event-interval", "<ms>", SAMPLE_OPT_DOUBLE, &sample.eventInterval,
                  "Periodic events, 0 = off (default 5000)")
};

static UA_Boolean
parseArgs(int argc, char **argv) {
    sample.hostname = sample_systemHostname();
    if(!sample_parseOptions(argc, argv, options, sizeof(options) / sizeof(options[0])))
        return false;
    if((sample.certFile == NULL) != (sample.keyFile == NULL)) {
        fprintf(stderr, "--cert and --key have to be used together\n");
        return false;
    }
    if(sample.subscribePublisherId == 0)
        sample.subscribePublisherId = sample.publisherId;
    /* Lower limits of the intervals */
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

/**
 * Server Configuration
 * ^^^^^^^^^^^^^^^^^^^^
 * The configuration starts from ``UA_ServerConfig_setDefault`` (in
 * sample_configureSecurity). Only the settings below differ. Among the
 * defaults: Sessions time out after one hour at most, SecurityTokens live ten
 * minutes, 1024 Subscriptions in total and 64 per Session, 1000 notifications
 * per Publish and 120 s for asynchronous operations. */

static UA_StatusCode
configureServer(UA_ServerConfig *config) {
    config->logging = UA_Log_Stdout_new(sample.logLevel);

    /* The SecurityPolicies, Endpoints, trust lists and the users */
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
    UA_String_clear(&config->buildInfo.productUri);
    config->buildInfo.productUri = UA_STRING_ALLOC(SAMPLE_PRODUCT_URI);
    UA_String_clear(&config->buildInfo.productName);
    config->buildInfo.productName = UA_STRING_ALLOC(SAMPLE_APPLICATION_NAME);

    /* The server listens on all interfaces. The --dns-name URLs come before
     * the URL with the system host name, which the TCP layer adds at startup.
     * They are registered at the LDS as well. */
    sample_addDiscoveryUrls(config, sample.dnsNames, sample.dnsNamesSize, sample.port);

    /* Generous limits for many parallel test clients. The fast intervals
     * (10 ms) allow tests of the revised intervals. */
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
    /* Historical access with an in-memory backend: the history is lost when
     * the server stops. HistoryRead returns any number of values (in pages of
     * 1000, see extras.c), HistoryUpdate supports insert, replace, update and
     * delete raw. The gathering is owned by the database, the backend by the
     * sample. */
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
 * ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^
 * SampleServer/Info lists the compiled features and the credentials, so a
 * tester can check the build without the log. */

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
#ifdef UA_ENABLE_PUBSUB
    "PubSub UADP",
#endif
#ifdef UA_ENABLE_PUBSUB_INFORMATIONMODEL
    "PubSub Information Model",
#endif
#ifdef UA_ENABLE_PUBSUB_FILE_CONFIG
    "PubSub File Configuration",
#endif
#ifdef UA_ENABLE_DIAGNOSTICS
    "Diagnostics",
#endif
#ifdef UA_ENABLE_AUDITING
    "Auditing",
#endif
#ifdef UA_ENABLE_DRIVER_FILE_TRANSFER
    "File Transfer",
#endif
    "Discovery",
    "Events",
    "Alarms & Conditions",
    "Async Methods"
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
 * ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^
 * The server registers at the LDS at startup and every ``--lds-interval``
 * seconds with RegisterServer2 (RegisterServer as a fallback). The
 * RegisteredServer contains the ApplicationUri, the ProductUri, the
 * ApplicationName and the DiscoveryUrls. The LDS removes servers that do not
 * re-register within its cleanup timeout (one hour by default). The
 * registration is asynchronous, the server logs the result. Security of the
 * registration: see sample_configureDiscoveryClient in security.c. Any
 * Part 12 LDS works, for example the one of the OPC Foundation. */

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

/* Deregister (IsOnline = false) and give the asynchronous request up to two
 * seconds to complete before the server shuts down */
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
 * ^^^^
 * The order matters: the sample namespace is added first, so its index is 2
 * (DI gets 3). Nodes that need a started driver (alarms, file transfer) are
 * added after ``UA_Server_run_startup``. A failed step is logged and the
 * server starts without it. */

static void
checkStep(const char *step, UA_StatusCode res) {
    if(res != UA_STATUSCODE_GOOD)
        UA_LOG_WARNING(UA_Server_getConfig(sample.server)->logging,
                       UA_LOGCATEGORY_APPLICATION, "%s: %s", step,
                       UA_StatusCode_name(res));
}

int main(int argc, char **argv) {
    if(!parseArgs(argc, argv))
        return EXIT_FAILURE;

    if(sample.createCertificates) {
        UA_Logger *logger = UA_Log_Stdout_new(sample.logLevel);
        UA_StatusCode res = sample_createCertificates(logger);
        logger->clear(logger);
        return res == UA_STATUSCODE_GOOD ? EXIT_SUCCESS : EXIT_FAILURE;
    }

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

    checkStep("DI companion specification", sample_loadDI(sample.server));
    checkStep("Role mappings", sample_configureRoles(sample.server));
    checkStep("GDS Receiver", sample_addGdsReceiver());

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

    if(!sample.noLds) {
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

    /* Ctrl-C or SIGTERM: save the PubSub configuration (--pubsub-config) and
     * deregister at the LDS */
    sample_savePubSub();
    if(!sample.noLds) {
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
