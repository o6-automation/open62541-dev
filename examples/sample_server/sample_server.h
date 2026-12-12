/* This work is licensed under a Creative Commons CCZero 1.0 Universal License.
 * See http://creativecommons.org/publicdomain/zero/1.0/ for more information. */

/* Shared declarations of the sample server. See README.md for an overview. */

#ifndef SAMPLE_SERVER_H_
#define SAMPLE_SERVER_H_

#include <open62541/client.h>
#include <open62541/server.h>
#include <open62541/driver/alarms_conditions.h>
#ifdef UA_ENABLE_DRIVER_FILE_TRANSFER
#include <open62541/driver/file_transfer.h>
#endif
#ifdef UA_ENABLE_DRIVER_LOGOBJECT
#include <open62541/driver/logobject.h>
#endif

#ifdef UA_ENABLE_DRIVER_GDS_RECEIVER
# include <open62541/driver/gds_receiver.h>
#endif

#ifdef UA_ENABLE_HISTORIZING
# include <open62541/plugin/historydata/history_data_gathering_default.h>
#endif

#include "sample_util.h"

#define SAMPLE_APPLICATION_URI "urn:open62541:SampleServer"
/* Company name + product name, as the IOP asks for MQTT PublisherIds */
#define SAMPLE_MQTT_PUBLISHER_ID "o6-automation-open62541-SampleServer"
#define SAMPLE_APPLICATION_NAME "open62541 Sample Server"
#define SAMPLE_PRODUCT_URI "https://open62541.org/SampleServer"
#define SAMPLE_NAMESPACE_URI "http://open62541.org/SampleServer/"

#define SAMPLE_DEFAULT_PORT 4841
/* The open62541 client connects only to the first address of a host name.
 * "localhost" can resolve to ::1 first, and an LDS that listens on IPv4 only
 * (for example the o6 sample LDS) is not reached. */
#define SAMPLE_DEFAULT_LDS "opc.tcp://127.0.0.1:4840"

/* AccessLevel of the writable sample Variables. StatusWrite and TimestampWrite
 * accept Writes that carry a StatusCode or timestamps, for example
 * python-asyncua sends a SourceTimestamp with every write. */
#define SAMPLE_ACCESSLEVEL_RW                                           \
    (UA_ACCESSLEVELMASK_READ | UA_ACCESSLEVELMASK_WRITE |               \
     UA_ACCESSLEVELMASK_STATUSWRITE | UA_ACCESSLEVELMASK_TIMESTAMPWRITE)

/* Maximum number of --trust certificates */
#define SAMPLE_MAX_TRUST 32

/* Number of elements of the one-dimensional sample arrays */
#define SAMPLE_ARRAY_LENGTH 10

typedef struct {
    /* Command line options */
    UA_UInt16 port;
    UA_LogLevel logLevel;
    const char *hostname;        /* Host name in the certificates and endpoints */
    const char *dnsNames[SAMPLE_MAX_DNS_NAMES]; /* --dns-name: more DNS names */
    size_t dnsNamesSize;
    const char *applicationUri;
    const char *pkiDir;          /* Own certificates and trust lists */
    const char *certFile;        /* Optional RSA application certificate */
    const char *keyFile;
    UA_Boolean trustAll;         /* Accept every client and user certificate */
    const char *trust[SAMPLE_MAX_TRUST]; /* --trust certificates */
    size_t trustSize;
    UA_Boolean createCertificates; /* Create the certificates and exit */
    UA_Boolean noNone;           /* Do not offer SecurityPolicy#None */
    UA_Boolean deprecated;       /* Also offer Basic128Rsa15 and Basic256 */
    UA_Boolean allowNonePassword;
    const char *filesDir;        /* Directory served by the file transfer */
    const char *pubsubEthUrl;    /* --pubsub-eth: additional Layer 2 connection */
    const char *pubsubEthInterface;
    const char *mqttUrl;         /* --mqtt-url: MQTT connections (UADP, JSON) */
    const char *mqttUsername;
    const char *mqttPassword;
    const char *mqttPublisherId; /* String PublisherId of the MQTT connections */
    UA_Double mqttPublishingInterval; /* Slower than UDP: shared broker */
    UA_Boolean pubsub;
    const char *pubsubUrl;
    const char *pubsubInterface;
    UA_UInt16 publisherId;
    UA_UInt16 subscribePublisherId;
    UA_Double publishingInterval;
    const char *pubsubConfigFile;
    const char *ldsUrl;          /* NULL disables the registration */
    UA_Boolean ldsNone;          /* Register over SecurityPolicy#None */
    UA_Double ldsInterval;       /* Re-registration interval in seconds */
    const char *reverseUrl;
    UA_Double simulationInterval;
    UA_Double eventInterval;
    SampleGdsPull gdsPull;       /* --gds-pull... */

    /* Runtime state */
    UA_Server *server;
    UA_UInt16 ns;                /* Namespace of the sample nodes */
    UA_AlarmConditionsDriver *acDriver;
#ifdef UA_ENABLE_DRIVER_GDS_RECEIVER
    UA_GDSReceiver *gdsReceiver;
#endif
#ifdef UA_ENABLE_HISTORIZING
    UA_HistoryDataGathering gathering;
    UA_HistoryDataBackend historyBackend;
#endif
#ifdef UA_ENABLE_DRIVER_LOGOBJECT
    UA_Driver *logDriver;
    UA_NodeId logObjectId;
#endif
    UA_UInt64 simulationCallbackId;
    UA_UInt64 fastCallbackId;
    UA_UInt64 eventCallbackId;
    UA_UInt64 discoveryCallbackId;
    UA_UInt32 tick;              /* Simulation counter */
} SampleServer;

extern SampleServer sample;

/* NodeId of a sample node with a string identifier */
static UA_INLINE UA_NodeId
sampleId(const char *id) {
    return UA_NODEID_STRING(sample.ns, (char*)(uintptr_t)id);
}

/* security.c */
UA_StatusCode sample_configureSecurity(UA_ServerConfig *config);
UA_StatusCode sample_configureUsers(UA_ServerConfig *config);
UA_StatusCode sample_configureRoles(UA_Server *server);
UA_StatusCode sample_addGdsReceiver(void);
UA_StatusCode sample_addGdsPull(void);
UA_StatusCode sample_configureDiscoveryClient(UA_ClientConfig *cc);
UA_StatusCode sample_createCertificates(const UA_Logger *logger);

/* addressspace.c */
UA_StatusCode sample_addFolder(const char *id, const char *name,
                               const UA_NodeId parent);
UA_StatusCode sample_addCustomDataTypes(void);
UA_StatusCode sample_addStaticNodes(void);
UA_StatusCode sample_addDynamicNodes(void);
UA_StatusCode sample_addDataAccessNodes(void);
UA_StatusCode sample_addBrowseNodes(void);
void sample_startSimulation(void);
void sample_fillValue(const UA_DataType *type, UA_UInt32 seed, void *dst);

/* methods.c */
UA_StatusCode sample_addMethods(void);

/* events.c */
UA_StatusCode sample_addEvents(void);
UA_StatusCode sample_addAlarms(void);
UA_StatusCode sample_generateEvent(UA_UInt16 severity, const char *message);

/* extras.c */
UA_StatusCode sample_addHistory(void);
UA_StatusCode sample_mountFileTransfer(void);
UA_StatusCode sample_addLogObjects(void);
UA_StatusCode sample_addAccessControlNodes(void);
void sample_logRecord(UA_UInt16 severity, const char *source, const char *text);

/* pubsub.c */
UA_StatusCode sample_addPubSub(void);
UA_StatusCode sample_startPubSub(void);
void sample_savePubSub(void);

#endif /* SAMPLE_SERVER_H_ */
