/* This work is licensed under a Creative Commons CCZero 1.0 Universal License.
 * See http://creativecommons.org/publicdomain/zero/1.0/ for more information. */

/* PubSub (Part 14) of the sample server.
 *
 * Without --pubsub-config a demo configuration is created:
 *
 * - Connection "SampleServer UADP": pubsub-udp-uadp (pubsub-eth-uadp for an
 *   opc.eth:// --pubsub-url), default opc.udp://224.0.0.22:4840/, UInt16
 *   PublisherId 62541 (--publisher-id)
 * - WriterGroup 1 "SampleServer WriterGroup" (--publishing-interval, default
 *   1000 ms, KeepAlive ten times as long) with DataSetWriter 1 for the
 *   "SampleServer PDS" (simulation values, KeyFrameCount 10) and the heartbeat
 *   DataSetWriter 5 without a PublishedDataSet
 * - WriterGroup 2 "SampleServer DataSets": DataSetWriter 2 with all built-in
 *   types, DataSetWriter 4 with the structures (nested, optional fields,
 *   union)
 * - WriterGroup 3 "SampleServer Arrays": DataSetWriter 3 with the arrays
 * - ReaderGroup with a DataSetReader for PublisherId --subscribe-to (default:
 *   the own one), WriterGroup 1 and DataSetWriter 1. It writes into
 *   SampleServer/PubSub/Subscribed. To receive another publisher, it has to
 *   publish WriterGroup 1 / DataSetWriter 1 with the same fields.
 * - --pubsub-eth: a Layer 2 connection with WriterGroups 1 and 2. The arrays
 *   do not fit into an Ethernet frame. Raw sockets need root or CAP_NET_RAW.
 * - --mqtt-url: MQTT connections with UADP and JSON encoding and the String
 *   PublisherId --mqtt-publisher-id. The WriterGroups publish to
 *   opcua/<uadp|json>/data/<PublisherId>/<Group> every --mqtt-interval
 *   (default 5000 ms). The JSON ids are offset by 10. open62541 publishes no
 *   DataSetMetaData and status messages over MQTT.
 *
 * The configuration is mirrored in the PublishSubscribe Object (PubSub
 * information model), so clients change it at runtime with AddConnection etc.
 *
 * With --pubsub-config <file> the configuration is loaded from the file (a
 * UABinaryFileDataType) at startup and written back to the file on shutdown.
 * If the file does not exist, the demo configuration is used and saved. If it
 * cannot be loaded, the server starts with the demo configuration and keeps
 * the file unchanged.
 *
 * Without a multicast route (a VPN, a laptop without a default route),
 * sending fails with "No route to host". Use a unicast address for local
 * tests, for example --pubsub-url opc.udp://127.0.0.1:4850/. */

#include <open62541/server.h>

#include <stdio.h>
#include <string.h>

#include "common.h"
#include "sample_server.h"

#ifdef UA_ENABLE_PUBSUB

#include <open62541/server_pubsub.h>

#define SAMPLE_WRITERGROUP_ID 1
#define SAMPLE_DATASETWRITER_ID 1

/* Further WriterGroups and DataSetWriters of the demo configuration. The JSON
 * connection uses the same PublisherId as the MQTT UADP connection, its ids
 * are offset by SAMPLE_JSON_ID_OFFSET. */
#define SAMPLE_DATASETS_WRITERGROUP_ID 2
#define SAMPLE_ARRAYS_WRITERGROUP_ID 3
#define SAMPLE_ALLTYPES_WRITER_ID 2
#define SAMPLE_ARRAYS_WRITER_ID 3
#define SAMPLE_STRUCTURES_WRITER_ID 4
#define SAMPLE_HEARTBEAT_WRITER_ID 5
#define SAMPLE_JSON_ID_OFFSET 10

typedef struct {
    const char *field;
    const char *variable;
} SampleField;

static const SampleField publishedFields[] = {
    {"Counter", "Dynamic.Simulation.Counter"},
    {"Sine", "Dynamic.Simulation.Sine"},
    {"Sawtooth", "Dynamic.Simulation.Sawtooth"},
    {"BooleanToggle", "Dynamic.Simulation.BooleanToggle"},
    {"Timestamp", "Dynamic.Simulation.Timestamp"},
    {"Text", "Dynamic.Simulation.Text"},
    {"Int16", "Dynamic.Scalar.Int16"},
    {"Int32", "Dynamic.Scalar.Int32"},
    {"UInt64", "Dynamic.Scalar.UInt64"},
    {"Float", "Dynamic.Scalar.Float"},
    {"Double", "Dynamic.Scalar.Double"},
    {"Guid", "Dynamic.Scalar.Guid"}
};

#define PUBLISHED_FIELDS_SIZE (sizeof(publishedFields) / sizeof(publishedFields[0]))

/* The built-in DataTypes 1..21 of Dynamic/Scalar and Dynamic/Array */
static const char *builtinTypes[] = {
    "Boolean", "SByte", "Byte", "Int16", "UInt16", "Int32", "UInt32", "Int64",
    "UInt64", "Float", "Double", "String", "DateTime", "Guid", "ByteString",
    "XmlElement", "NodeId", "ExpandedNodeId", "StatusCode", "QualifiedName",
    "LocalizedText"
};

#define BUILTIN_TYPES_SIZE (sizeof(builtinTypes) / sizeof(builtinTypes[0]))

/* Simple structures, then a nested structure, one with optional fields and a
 * union */
static const SampleField structureFields[] = {
    {"SamplePoint", "Static.CustomTypes.SamplePoint"},
    {"Range", "Static.Structures.Range"},
    {"SampleMeasurement", "Static.CustomTypes.SampleMeasurement"},
    {"SampleOptional", "Static.CustomTypes.SampleOptional"},
    {"SampleUnion", "Static.CustomTypes.SampleUnion"}
};

#define STRUCTURE_FIELDS_SIZE (sizeof(structureFields) / sizeof(structureFields[0]))

/* The PublishedDataSets are shared by all connections */
static struct {
    UA_NodeId simulation;
    UA_NodeId allTypes;
    UA_NodeId arrays;
    UA_NodeId structures;
} pds;

static UA_StatusCode
addPublishedDataSet(const char *name, UA_NodeId *pdsId) {
    UA_PublishedDataSetConfig pdsConfig;
    memset(&pdsConfig, 0, sizeof(pdsConfig));
    pdsConfig.publishedDataSetType = UA_PUBSUB_DATASET_PUBLISHEDITEMS;
    pdsConfig.name = UA_STRING((char*)(uintptr_t)name);
    return UA_Server_addPublishedDataSet(sample.server, &pdsConfig, pdsId).addResult;
}

/* Add the Value of a sample Variable as a field. Variables that do not exist
 * (for example in a reduced build) are skipped. */
static UA_StatusCode
addField(const UA_NodeId pdsId, const char *alias, const char *variable) {
    UA_NodeId dataType;
    if(UA_Server_readDataType(sample.server, sampleId(variable), &dataType) !=
       UA_STATUSCODE_GOOD) {
        UA_LOG_WARNING(UA_Server_getConfig(sample.server)->logging,
                       UA_LOGCATEGORY_APPLICATION,
                       "PubSub: %s does not exist, the field %s is skipped",
                       variable, alias);
        return UA_STATUSCODE_GOOD;
    }
    UA_NodeId_clear(&dataType);
    UA_DataSetFieldConfig fieldConfig;
    memset(&fieldConfig, 0, sizeof(fieldConfig));
    fieldConfig.dataSetFieldType = UA_PUBSUB_DATASETFIELD_VARIABLE;
    fieldConfig.field.variable.fieldNameAlias = UA_STRING((char*)(uintptr_t)alias);
    fieldConfig.field.variable.publishParameters.publishedVariable = sampleId(variable);
    fieldConfig.field.variable.publishParameters.attributeId = UA_ATTRIBUTEID_VALUE;
    return UA_Server_addDataSetField(sample.server, pdsId, &fieldConfig, NULL).result;
}

static UA_StatusCode
addPublishedDataSets(void) {
    /* Status codes are OR-ed here: any bit set means an error, the PDS that
     * failed is not used by the WriterGroups anyway */
    UA_StatusCode res = addPublishedDataSet("SampleServer PDS", &pds.simulation);
    for(size_t i = 0; i < PUBLISHED_FIELDS_SIZE; i++)
        res |= addField(pds.simulation, publishedFields[i].field,
                        publishedFields[i].variable);

    char variable[64];
    res |= addPublishedDataSet("SampleServer AllTypes", &pds.allTypes);
    for(size_t i = 0; i < BUILTIN_TYPES_SIZE; i++) {
        snprintf(variable, sizeof(variable), "Dynamic.Scalar.%s", builtinTypes[i]);
        res |= addField(pds.allTypes, builtinTypes[i], variable);
    }
    res |= addPublishedDataSet("SampleServer Arrays", &pds.arrays);
    for(size_t i = 0; i < BUILTIN_TYPES_SIZE; i++) {
        snprintf(variable, sizeof(variable), "Dynamic.Array.%s", builtinTypes[i]);
        res |= addField(pds.arrays, builtinTypes[i], variable);
    }
    res |= addPublishedDataSet("SampleServer Structures", &pds.structures);
    for(size_t i = 0; i < STRUCTURE_FIELDS_SIZE; i++)
        res |= addField(pds.structures, structureFields[i].field,
                        structureFields[i].variable);
    return res;
}

/* A WriterGroup with UADP or JSON encoding. With a queueName (MQTT) the
 * NetworkMessages are published to that topic, with the slower MQTT
 * PublishingInterval (--mqtt-interval). */
static UA_StatusCode
addWriterGroup(const UA_NodeId connectionId, const char *name, UA_UInt16 writerGroupId,
               UA_Boolean json, const char *queueName, UA_NodeId *writerGroupNodeId) {
    UA_WriterGroupConfig wgConfig;
    memset(&wgConfig, 0, sizeof(wgConfig));
    wgConfig.name = UA_STRING((char*)(uintptr_t)name);
    wgConfig.writerGroupId = writerGroupId;
    wgConfig.publishingInterval = queueName ?
        sample.mqttPublishingInterval : sample.publishingInterval;
    wgConfig.keepAliveTime = 10.0 * wgConfig.publishingInterval;

    UA_UadpWriterGroupMessageDataType uadpMessage;
#ifdef UA_ENABLE_JSON_ENCODING
    UA_JsonWriterGroupMessageDataType jsonMessage;
    if(json) {
        wgConfig.encodingMimeType = UA_PUBSUB_ENCODING_JSON;
        UA_JsonWriterGroupMessageDataType_init(&jsonMessage);
        jsonMessage.networkMessageContentMask = (UA_JsonNetworkMessageContentMask)
            (UA_JSONNETWORKMESSAGECONTENTMASK_NETWORKMESSAGEHEADER |
             UA_JSONNETWORKMESSAGECONTENTMASK_DATASETMESSAGEHEADER |
             UA_JSONNETWORKMESSAGECONTENTMASK_PUBLISHERID);
        UA_ExtensionObject_setValue(&wgConfig.messageSettings, &jsonMessage,
                                    &UA_TYPES[UA_TYPES_JSONWRITERGROUPMESSAGEDATATYPE]);
    } else
#endif
    {
        /* UADP with the NetworkMessage and DataSetMessage headers that most
         * implementations expect for the dynamic layout */
        (void)json;
        wgConfig.encodingMimeType = UA_PUBSUB_ENCODING_UADP;
        UA_UadpWriterGroupMessageDataType_init(&uadpMessage);
        uadpMessage.networkMessageContentMask = (UA_UadpNetworkMessageContentMask)
            (UA_UADPNETWORKMESSAGECONTENTMASK_PUBLISHERID |
             UA_UADPNETWORKMESSAGECONTENTMASK_GROUPHEADER |
             UA_UADPNETWORKMESSAGECONTENTMASK_WRITERGROUPID |
             UA_UADPNETWORKMESSAGECONTENTMASK_GROUPVERSION |
             UA_UADPNETWORKMESSAGECONTENTMASK_NETWORKMESSAGENUMBER |
             UA_UADPNETWORKMESSAGECONTENTMASK_SEQUENCENUMBER |
             UA_UADPNETWORKMESSAGECONTENTMASK_PAYLOADHEADER);
        UA_ExtensionObject_setValue(&wgConfig.messageSettings, &uadpMessage,
                                    &UA_TYPES[UA_TYPES_UADPWRITERGROUPMESSAGEDATATYPE]);
    }

    UA_BrokerWriterGroupTransportDataType broker;
    if(queueName) {
        UA_BrokerWriterGroupTransportDataType_init(&broker);
        broker.queueName = UA_STRING((char*)(uintptr_t)queueName);
        broker.requestedDeliveryGuarantee = UA_BROKERTRANSPORTQUALITYOFSERVICE_BESTEFFORT;
        UA_ExtensionObject_setValue(&wgConfig.transportSettings, &broker,
                                    &UA_TYPES[UA_TYPES_BROKERWRITERGROUPTRANSPORTDATATYPE]);
    }
    return UA_Server_addWriterGroup(sample.server, connectionId, &wgConfig,
                                    writerGroupNodeId);
}

/* A DataSetWriter for the PublishedDataSet. A null pdsId adds a heartbeat
 * writer (DataSetMessages without fields). */
static UA_StatusCode
addWriter(const UA_NodeId writerGroupId, const char *name, UA_UInt16 writerId,
          const UA_NodeId pdsId, UA_Boolean json, UA_UInt32 keyFrameCount) {
    UA_DataSetWriterConfig dswConfig;
    memset(&dswConfig, 0, sizeof(dswConfig));
    dswConfig.name = UA_STRING((char*)(uintptr_t)name);
    dswConfig.dataSetWriterId = writerId;
    dswConfig.keyFrameCount = keyFrameCount;

    UA_UadpDataSetWriterMessageDataType uadpMessage;
#ifdef UA_ENABLE_JSON_ENCODING
    UA_JsonDataSetWriterMessageDataType jsonMessage;
    if(json) {
        UA_JsonDataSetWriterMessageDataType_init(&jsonMessage);
        jsonMessage.dataSetMessageContentMask = (UA_JsonDataSetMessageContentMask)
            (UA_JSONDATASETMESSAGECONTENTMASK_DATASETWRITERID |
             UA_JSONDATASETMESSAGECONTENTMASK_METADATAVERSION |
             UA_JSONDATASETMESSAGECONTENTMASK_SEQUENCENUMBER |
             UA_JSONDATASETMESSAGECONTENTMASK_TIMESTAMP |
             UA_JSONDATASETMESSAGECONTENTMASK_STATUS |
             UA_JSONDATASETMESSAGECONTENTMASK_MESSAGETYPE);
        UA_ExtensionObject_setValue(&dswConfig.messageSettings, &jsonMessage,
                                    &UA_TYPES[UA_TYPES_JSONDATASETWRITERMESSAGEDATATYPE]);
    } else
#endif
    {
        (void)json;
        UA_UadpDataSetWriterMessageDataType_init(&uadpMessage);
        uadpMessage.dataSetMessageContentMask = (UA_UadpDataSetMessageContentMask)
            (UA_UADPDATASETMESSAGECONTENTMASK_TIMESTAMP |
             UA_UADPDATASETMESSAGECONTENTMASK_STATUS |
             UA_UADPDATASETMESSAGECONTENTMASK_MAJORVERSION |
             UA_UADPDATASETMESSAGECONTENTMASK_MINORVERSION |
             UA_UADPDATASETMESSAGECONTENTMASK_SEQUENCENUMBER);
        UA_ExtensionObject_setValue(&dswConfig.messageSettings, &uadpMessage,
                                    &UA_TYPES[UA_TYPES_UADPDATASETWRITERMESSAGEDATATYPE]);
    }

    /* The saved configuration (--pubsub-config) refers to the PublishedDataSet
     * by its name. open62541 saves only a DataSetName set here; a writer
     * without it is loaded as a heartbeat writer. */
    UA_PublishedDataSetConfig pdsConfig;
    memset(&pdsConfig, 0, sizeof(pdsConfig));
    if(!UA_NodeId_isNull(&pdsId) &&
       UA_Server_getPublishedDataSetConfig(sample.server, pdsId,
                                           &pdsConfig) == UA_STATUSCODE_GOOD)
        dswConfig.dataSetName = pdsConfig.name;
    UA_StatusCode res = UA_Server_addDataSetWriter(sample.server, writerGroupId,
                                                   pdsId, &dswConfig, NULL);
    UA_PublishedDataSetConfig_clear(&pdsConfig);
    return res;
}

/* The WriterGroups and DataSetWriters of one connection:
 *
 * - WriterGroup 1: the simulation values (DataSetWriter 1) and a heartbeat
 *   writer (5, not for MQTT)
 * - WriterGroup 2: all built-in types (2) and the structures (4)
 * - WriterGroup 3: the arrays (3). They do not fit into an Ethernet frame, so
 *   Layer 2 connections leave them out.
 *
 * topicPrefix is set for MQTT: the WriterGroups publish to
 * <topicPrefix>/<WriterGroup name>. */
/* Log a failed step with the component name. Returns the first error. */
static UA_StatusCode
checkStep(UA_StatusCode res, UA_StatusCode step, const char *what, const char *group) {
    if(step == UA_STATUSCODE_GOOD)
        return res;
    UA_LOG_WARNING(UA_Server_getConfig(sample.server)->logging, UA_LOGCATEGORY_APPLICATION,
                   "PubSub: could not add %s of %s: %s", what, group,
                   UA_StatusCode_name(step));
    return (res != UA_STATUSCODE_GOOD) ? res : step;
}

static UA_StatusCode
addWriters(const UA_NodeId connectionId, UA_Boolean json, const char *topicPrefix,
           UA_Boolean arrays, UA_Boolean heartbeat) {
    const UA_UInt16 o = json ? SAMPLE_JSON_ID_OFFSET : 0;
    const UA_UInt32 simulationKeyFrames = json ? 1 : 10;
    char topic[3][256];
    const char *queue[3] = {NULL, NULL, NULL};
    const char *groupName[3] = {"SampleServer WriterGroup", "SampleServer DataSets",
                                "SampleServer Arrays"};
    if(topicPrefix) {
        static const char *mqttGroupName[3] = {"Simulation", "DataSets", "Arrays"};
        for(size_t i = 0; i < 3; i++) {
            groupName[i] = mqttGroupName[i];
            snprintf(topic[i], sizeof(topic[i]), "%s/%s", topicPrefix, groupName[i]);
            queue[i] = topic[i];
        }
    }

    UA_StatusCode res = UA_STATUSCODE_GOOD;
    UA_NodeId wg;
    UA_StatusCode step = addWriterGroup(connectionId, groupName[0],
                                        (UA_UInt16)(SAMPLE_WRITERGROUP_ID + o), json,
                                        queue[0], &wg);
    res = checkStep(res, step, "the WriterGroup", groupName[0]);
    if(step == UA_STATUSCODE_GOOD) {
        res = checkStep(res, addWriter(wg, "SampleServer DataSetWriter",
                                       (UA_UInt16)(SAMPLE_DATASETWRITER_ID + o),
                                       pds.simulation, json, simulationKeyFrames),
                        "the simulation DataSetWriter", groupName[0]);
        if(heartbeat)
            res = checkStep(res, addWriter(wg, "SampleServer Heartbeat",
                                           (UA_UInt16)(SAMPLE_HEARTBEAT_WRITER_ID + o),
                                           UA_NODEID_NULL, json, 1),
                            "the heartbeat DataSetWriter", groupName[0]);
    }

    step = addWriterGroup(connectionId, groupName[1],
                          (UA_UInt16)(SAMPLE_DATASETS_WRITERGROUP_ID + o), json,
                          queue[1], &wg);
    res = checkStep(res, step, "the WriterGroup", groupName[1]);
    if(step == UA_STATUSCODE_GOOD) {
        res = checkStep(res, addWriter(wg, "AllTypes",
                                       (UA_UInt16)(SAMPLE_ALLTYPES_WRITER_ID + o),
                                       pds.allTypes, json, 1),
                        "the AllTypes DataSetWriter", groupName[1]);
        res = checkStep(res, addWriter(wg, "Structures",
                                       (UA_UInt16)(SAMPLE_STRUCTURES_WRITER_ID + o),
                                       pds.structures, json, 1),
                        "the Structures DataSetWriter", groupName[1]);
    }

    if(arrays) {
        step = addWriterGroup(connectionId, groupName[2],
                              (UA_UInt16)(SAMPLE_ARRAYS_WRITERGROUP_ID + o), json,
                              queue[2], &wg);
        res = checkStep(res, step, "the WriterGroup", groupName[2]);
        if(step == UA_STATUSCODE_GOOD)
            res = checkStep(res, addWriter(wg, "Arrays",
                                           (UA_UInt16)(SAMPLE_ARRAYS_WRITER_ID + o),
                                           pds.arrays, json, 1),
                            "the Arrays DataSetWriter", groupName[2]);
    }
    return res;
}

/* The target Variables of the subscriber have the DataType of the published
 * Variables. They are created independent of the configuration source, so
 * that a loaded configuration can use them as well. */
static UA_StatusCode
addSubscribedVariables(void) {
    UA_StatusCode res = sample_addFolder("PubSub.Subscribed", "Subscribed",
                                         sampleId("PubSub"));
    for(size_t i = 0; i < PUBLISHED_FIELDS_SIZE; i++) {
        /* Published Variables that do not exist are skipped (see addField) */
        UA_NodeId dataType = UA_NODEID_NULL;
        if(UA_Server_readDataType(sample.server, sampleId(publishedFields[i].variable),
                                  &dataType) != UA_STATUSCODE_GOOD)
            continue;
        char id[128];
        snprintf(id, sizeof(id), "PubSub.Subscribed.%s", publishedFields[i].field);
        UA_VariableAttributes attr = UA_VariableAttributes_default;
        attr.displayName =
            UA_LOCALIZEDTEXT("en-US", (char*)(uintptr_t)publishedFields[i].field);
        attr.dataType = dataType;
        attr.accessLevel = UA_ACCESSLEVELMASK_READ;
        res |= UA_Server_addVariableNode(
            sample.server, sampleId(id), sampleId("PubSub.Subscribed"),
            UA_NS0ID(ORGANIZES),
            UA_QUALIFIEDNAME(sample.ns, (char*)(uintptr_t)publishedFields[i].field),
            UA_NS0ID(BASEDATAVARIABLETYPE), attr, NULL, NULL);
        UA_NodeId_clear(&dataType);
    }
    return res;
}

static UA_StatusCode
addSubscriber(const UA_NodeId connectionId, const UA_DataSetMetaDataType *metaData) {
    UA_Server *server = sample.server;

    UA_ReaderGroupConfig rgConfig;
    memset(&rgConfig, 0, sizeof(rgConfig));
    rgConfig.name = UA_STRING("SampleServer ReaderGroup");
    UA_NodeId readerGroupId;
    UA_StatusCode res =
        UA_Server_addReaderGroup(server, connectionId, &rgConfig, &readerGroupId);
    if(res != UA_STATUSCODE_GOOD)
        return res;

    /* The reader expects the DataSet of the demo publisher. The target
     * Variables are named after the fields. */
    UA_DataSetReaderConfig drConfig;
    memset(&drConfig, 0, sizeof(drConfig));
    drConfig.name = UA_STRING("SampleServer DataSetReader");
    drConfig.publisherId.idType = UA_PUBLISHERIDTYPE_UINT16;
    drConfig.publisherId.id.uint16 = sample.subscribePublisherId;
    drConfig.writerGroupId = SAMPLE_WRITERGROUP_ID;
    drConfig.dataSetWriterId = SAMPLE_DATASETWRITER_ID;
    /* The publisher sends a key frame every 10 messages. Without the period
     * the reader discards every delta frame. A writer without changed values
     * sends nothing until the next key frame or keep-alive (10 intervals), so
     * the timeout is twice that. */
    drConfig.keyFrameCount = 10;
    drConfig.messageReceiveTimeout = 20.0 * sample.publishingInterval;
    drConfig.dataSetMetaData = *metaData;
    UA_NodeId readerId;
    res = UA_Server_addDataSetReader(server, readerGroupId, &drConfig, &readerId);
    if(res != UA_STATUSCODE_GOOD)
        return res;

    UA_FieldTargetDataType *targets = (UA_FieldTargetDataType*)
        UA_Array_new(metaData->fieldsSize, &UA_TYPES[UA_TYPES_FIELDTARGETDATATYPE]);
    if(!targets)
        return UA_STATUSCODE_BADOUTOFMEMORY;
    char id[128];
    for(size_t i = 0; i < metaData->fieldsSize; i++) {
        const UA_String name = metaData->fields[i].name;
        snprintf(id, sizeof(id), "PubSub.Subscribed.%.*s", (int)name.length,
                 (const char*)name.data);
        targets[i].attributeId = UA_ATTRIBUTEID_VALUE;
        targets[i].targetNodeId = UA_NODEID_STRING_ALLOC(sample.ns, id);
    }
    res = UA_Server_setDataSetReaderTargetVariables(server, readerId,
                                                    metaData->fieldsSize, targets);
    UA_Array_delete(targets, metaData->fieldsSize,
                    &UA_TYPES[UA_TYPES_FIELDTARGETDATATYPE]);
    return res;
}

static UA_StatusCode
addConnection(const char *name, const char *url, const char *networkInterface,
              const char *transportProfile, const UA_PublisherId *publisherId,
              const UA_KeyValueMap *properties, UA_NodeId *connectionId) {
    UA_PubSubConnectionConfig connectionConfig;
    memset(&connectionConfig, 0, sizeof(connectionConfig));
    connectionConfig.name = UA_STRING((char*)(uintptr_t)name);
    UA_NetworkAddressUrlDataType address;
    UA_NetworkAddressUrlDataType_init(&address);
    address.url = UA_STRING((char*)(uintptr_t)url);
    if(networkInterface)
        address.networkInterface = UA_STRING((char*)(uintptr_t)networkInterface);
    UA_Variant_setScalar(&connectionConfig.address, &address,
                         &UA_TYPES[UA_TYPES_NETWORKADDRESSURLDATATYPE]);
    connectionConfig.transportProfileUri = UA_STRING((char*)(uintptr_t)transportProfile);
    connectionConfig.publisherId = *publisherId;
    if(properties)
        connectionConfig.connectionProperties = *properties;
    return UA_Server_addPubSubConnection(sample.server, &connectionConfig, connectionId);
}

#define PROFILE_UDP_UADP "http://opcfoundation.org/UA-Profile/Transport/pubsub-udp-uadp"
#define PROFILE_ETH_UADP "http://opcfoundation.org/UA-Profile/Transport/pubsub-eth-uadp"
#define PROFILE_MQTT_UADP "http://opcfoundation.org/UA-Profile/Transport/pubsub-mqtt-uadp"
#define PROFILE_MQTT_JSON "http://opcfoundation.org/UA-Profile/Transport/pubsub-mqtt-json"

/* MQTT connections for UADP and JSON with the topic tree
 * opcua/<uadp|json>/data/<PublisherId>/<WriterGroup> (Part 14, 7.3.4.7) */
static UA_StatusCode
addMqttConnections(void) {
    if(!sample.mqttUrl)
        return UA_STATUSCODE_GOOD;
#ifndef UA_ENABLE_MQTT
    UA_LOG_WARNING(UA_Server_getConfig(sample.server)->logging,
                   UA_LOGCATEGORY_APPLICATION,
                   "Built without UA_ENABLE_MQTT. --mqtt-url is ignored.");
    return UA_STATUSCODE_GOOD;
#else
    UA_PublisherId publisherId;
    publisherId.idType = UA_PUBLISHERIDTYPE_STRING;
    publisherId.id.string = UA_STRING((char*)(uintptr_t)sample.mqttPublisherId);

    /* Login at the broker. The MQTT connection of open62541 does not send
     * the login yet. */
    UA_String username = UA_STRING((char*)(uintptr_t)sample.mqttUsername);
    UA_String password = UA_STRING((char*)(uintptr_t)sample.mqttPassword);
    UA_KeyValuePair login[2];
    UA_KeyValueMap properties = {0, login};
    if(sample.mqttUsername) {
        login[properties.mapSize].key = UA_QUALIFIEDNAME(0, "username");
        UA_Variant_setScalar(&login[properties.mapSize++].value, &username,
                             &UA_TYPES[UA_TYPES_STRING]);
    }
    if(sample.mqttPassword) {
        login[properties.mapSize].key = UA_QUALIFIEDNAME(0, "password");
        UA_Variant_setScalar(&login[properties.mapSize++].value, &password,
                             &UA_TYPES[UA_TYPES_STRING]);
    }

    char prefix[256];
    UA_NodeId connectionId;
    UA_StatusCode res = addConnection("SampleServer MQTT UADP", sample.mqttUrl, NULL,
                                      PROFILE_MQTT_UADP, &publisherId, &properties,
                                      &connectionId);
    snprintf(prefix, sizeof(prefix), "opcua/uadp/data/%s", sample.mqttPublisherId);
    if(res == UA_STATUSCODE_GOOD)
        res = addWriters(connectionId, false, prefix, true, false);
# ifdef UA_ENABLE_JSON_ENCODING
    UA_StatusCode res2 = addConnection("SampleServer MQTT JSON", sample.mqttUrl, NULL,
                                       PROFILE_MQTT_JSON, &publisherId, &properties,
                                       &connectionId);
    snprintf(prefix, sizeof(prefix), "opcua/json/data/%s", sample.mqttPublisherId);
    if(res2 == UA_STATUSCODE_GOOD)
        res2 = addWriters(connectionId, true, prefix, true, false);
    res |= res2;
# endif
    return res;
#endif
}

static UA_StatusCode
addDemoConfiguration(void) {
    UA_Server *server = sample.server;
    UA_StatusCode res = addPublishedDataSets();
    if(res != UA_STATUSCODE_GOOD)
        return res;

    /* The UDP (or Ethernet) connection of --pubsub-url with the subscriber */
    UA_PublisherId publisherId;
    publisherId.idType = UA_PUBLISHERIDTYPE_UINT16;
    publisherId.id.uint16 = sample.publisherId;
    UA_Boolean eth = (strncmp(sample.pubsubUrl, "opc.eth://", 10) == 0);
    UA_NodeId connectionId;
    res = addConnection("SampleServer UADP", sample.pubsubUrl, sample.pubsubInterface,
                        eth ? PROFILE_ETH_UADP : PROFILE_UDP_UADP, &publisherId, NULL,
                        &connectionId);
    if(res != UA_STATUSCODE_GOOD)
        return res;
    res = addWriters(connectionId, false, NULL, !eth, true);
    if(res != UA_STATUSCODE_GOOD)
        return res;

    /* The subscriber uses the MetaData of the published DataSet */
    UA_DataSetMetaDataType metaData;
    UA_DataSetMetaDataType_init(&metaData);
    res = UA_Server_getPublishedDataSetMetaData(server, pds.simulation, &metaData);
    if(res != UA_STATUSCODE_GOOD)
        return res;
    res = addSubscriber(connectionId, &metaData);
    UA_DataSetMetaDataType_clear(&metaData);
    if(res != UA_STATUSCODE_GOOD)
        return res;

    /* An additional Layer 2 connection (--pubsub-eth) */
    if(sample.pubsubEthUrl) {
        UA_NodeId ethConnectionId;
        res = addConnection("SampleServer Ethernet", sample.pubsubEthUrl,
                            sample.pubsubEthInterface, PROFILE_ETH_UADP, &publisherId,
                            NULL, &ethConnectionId);
        if(res == UA_STATUSCODE_GOOD)
            res = addWriters(ethConnectionId, false, NULL, false, true);
        if(res != UA_STATUSCODE_GOOD)
            UA_LOG_WARNING(UA_Server_getConfig(server)->logging,
                           UA_LOGCATEGORY_APPLICATION,
                           "Could not add the Ethernet connection %s: %s",
                           sample.pubsubEthUrl, UA_StatusCode_name(res));
    }

    /* MQTT connections to a broker (--mqtt-url) */
    res = addMqttConnections();
    if(res != UA_STATUSCODE_GOOD)
        UA_LOG_WARNING(UA_Server_getConfig(server)->logging, UA_LOGCATEGORY_APPLICATION,
                       "Could not add the MQTT connections to %s: %s",
                       sample.mqttUrl, UA_StatusCode_name(res));
    return UA_STATUSCODE_GOOD;
}

#ifdef UA_ENABLE_PUBSUB_FILE_CONFIG
/* The file of --pubsub-config could not be loaded */
static UA_Boolean pubsubConfigNotLoaded = false;
#endif

UA_StatusCode
sample_addPubSub(void) {
    if(sample.noPubsub)
        return UA_STATUSCODE_GOOD;
    UA_StatusCode res = sample_addFolder("PubSub", "PubSub", sampleId("SampleServer"));
    res |= addSubscribedVariables();

#ifdef UA_ENABLE_PUBSUB_FILE_CONFIG
    if(sample.pubsubConfigFile) {
        UA_ByteString file = loadFile(sample.pubsubConfigFile);
        if(file.length > 0) {
            /* Replaces the PubSub configuration of the server */
            UA_StatusCode load =
                UA_Server_loadPubSubConfigFromByteString(sample.server, file);
            UA_ByteString_clear(&file);
            if(load == UA_STATUSCODE_GOOD) {
                UA_LOG_INFO(UA_Server_getConfig(sample.server)->logging,
                            UA_LOGCATEGORY_APPLICATION,
                            "Loaded the PubSub configuration from %s",
                            sample.pubsubConfigFile);
                return res;
            }
            /* Keep the file. It is not overwritten on shutdown. */
            pubsubConfigNotLoaded = true;
            UA_LOG_WARNING(UA_Server_getConfig(sample.server)->logging,
                           UA_LOGCATEGORY_APPLICATION,
                           "Could not load the PubSub configuration from %s (%s). "
                           "Starting with the demo configuration.",
                           sample.pubsubConfigFile, UA_StatusCode_name(load));
        } else {
            UA_LOG_INFO(UA_Server_getConfig(sample.server)->logging,
                        UA_LOGCATEGORY_APPLICATION,
                        "%s does not exist. Starting with the demo configuration.",
                        sample.pubsubConfigFile);
        }
    }
#endif
    return res | addDemoConfiguration();
}

UA_StatusCode
sample_startPubSub(void) {
    if(sample.noPubsub)
        return UA_STATUSCODE_GOOD;
    return UA_Server_enableAllPubSubComponents(sample.server);
}

void
sample_savePubSub(void) {
#ifdef UA_ENABLE_PUBSUB_FILE_CONFIG
    if(sample.noPubsub || !sample.pubsubConfigFile || pubsubConfigNotLoaded)
        return;
    UA_ByteString buffer = UA_BYTESTRING_NULL;
    UA_StatusCode res =
        UA_Server_writePubSubConfigurationToByteString(sample.server, &buffer);
    if(res == UA_STATUSCODE_GOOD)
        res = writeFile(sample.pubsubConfigFile, buffer);
    UA_ByteString_clear(&buffer);
    UA_LOG_INFO(UA_Server_getConfig(sample.server)->logging, UA_LOGCATEGORY_APPLICATION,
                "Saved the PubSub configuration to %s: %s",
                sample.pubsubConfigFile, UA_StatusCode_name(res));
#endif
}

#else /* UA_ENABLE_PUBSUB */

UA_StatusCode
sample_addPubSub(void) {
    if(!sample.noPubsub)
        UA_LOG_WARNING(UA_Server_getConfig(sample.server)->logging,
                       UA_LOGCATEGORY_APPLICATION,
                       "Built without UA_ENABLE_PUBSUB. No PubSub.");
    return UA_STATUSCODE_GOOD;
}

UA_StatusCode
sample_startPubSub(void) {
    return UA_STATUSCODE_GOOD;
}

void
sample_savePubSub(void) {}

#endif /* UA_ENABLE_PUBSUB */
