/* This work is licensed under a Creative Commons CCZero 1.0 Universal License.
 * See http://creativecommons.org/publicdomain/zero/1.0/ for more information. */

/* Historical access, file transfer (Part 20), LogObjects (Part 26) and the
 * nodes that demonstrate the Role-Based Access Control (Part 18). */

#include <open62541/server.h>

#include <stdio.h>
#include <string.h>

#include "sample_server.h"
#include "sample_util.h"

/**
 * Historical Access
 * ^^^^^^^^^^^^^^^^^
 * Counter and Sine store every value written by the simulation. Writable
 * stores the values written by clients and supports HistoryUpdate
 * (insert, replace, update, delete). */

#ifdef UA_ENABLE_HISTORIZING
static UA_StatusCode
addHistorizedVariable(const char *id, const char *name, const UA_DataType *type,
                      UA_Byte accessLevel) {
    UA_VariableAttributes attr = UA_VariableAttributes_default;
    attr.displayName = UA_LOCALIZEDTEXT("en-US", (char*)(uintptr_t)name);
    attr.dataType = type->typeId;
    attr.accessLevel = accessLevel | UA_ACCESSLEVELMASK_HISTORYREAD;
    attr.historizing = true;
    void *value = UA_new(type);
    if(!value)
        return UA_STATUSCODE_BADOUTOFMEMORY;
    UA_Variant_setScalar(&attr.value, value, type);
    UA_NodeId nodeId = sampleId(id);
    UA_StatusCode res =
        UA_Server_addVariableNode(sample.server, nodeId, sampleId("History"),
                                  UA_NS0ID(ORGANIZES),
                                  UA_QUALIFIEDNAME(sample.ns, (char*)(uintptr_t)name),
                                  UA_NS0ID(BASEDATAVARIABLETYPE), attr, NULL, NULL);
    UA_Variant_clear(&attr.value);
    if(res != UA_STATUSCODE_GOOD)
        return res;

    UA_HistorizingNodeIdSettings setting;
    memset(&setting, 0, sizeof(setting));
    setting.historizingBackend = sample.historyBackend;
    setting.maxHistoryDataResponseSize = 1000;
    setting.historizingUpdateStrategy = UA_HISTORIZINGUPDATESTRATEGY_VALUESET;
    return sample.gathering.registerNodeId(sample.server, sample.gathering.context,
                                           &nodeId, setting);
}
#endif

UA_StatusCode
sample_addHistory(void) {
#ifdef UA_ENABLE_HISTORIZING
    UA_StatusCode res = sample_addFolder("History", "History", sampleId("SampleServer"));
    res |= addHistorizedVariable("History.Counter", "Counter",
                                 &UA_TYPES[UA_TYPES_UINT32], UA_ACCESSLEVELMASK_READ);
    res |= addHistorizedVariable("History.Sine", "Sine",
                                 &UA_TYPES[UA_TYPES_DOUBLE], UA_ACCESSLEVELMASK_READ);
    res |= addHistorizedVariable("History.Writable", "Writable",
                                 &UA_TYPES[UA_TYPES_DOUBLE],
                                 SAMPLE_ACCESSLEVEL_RW |
                                 UA_ACCESSLEVELMASK_HISTORYWRITE);
    return res;
#else
    UA_LOG_WARNING(UA_Server_getConfig(sample.server)->logging,
                   UA_LOGCATEGORY_APPLICATION,
                   "Built without UA_ENABLE_HISTORIZING. No historical access.");
    return UA_STATUSCODE_GOOD;
#endif
}

/**
 * File Transfer
 * ^^^^^^^^^^^^^
 * The directory ``--files`` (default ``sample_files``) is mounted as the
 * FileSystem Object below SampleServer/FileTransfer. It is prepared with a
 * text file, a CSV file, a 1 MiB binary file for chunked transfers and an
 * empty upload directory. Existing content is not overwritten. Additionally,
 * README.txt is exposed as a standalone read-only FileType Object. */

#ifdef UA_ENABLE_DRIVER_FILE_TRANSFER
static void
createFileIfMissing(const char *dir, const char *name, const UA_Byte *data,
                    size_t length) {
    char path[1024];
    snprintf(path, sizeof(path), "%s/%s", dir, name);
    FILE *f = fopen(path, "rb");
    if(f) {
        fclose(f);
        return;
    }
    f = fopen(path, "wb");
    if(!f)
        return;
    if(length > 0)
        fwrite(data, 1, length, f);
    fclose(f);
}

static void
prepareFiles(void) {
    const char *dir = sample.filesDir;
    char path[1024];
    sample_makeDirs(dir);
    snprintf(path, sizeof(path), "%s/data", dir);
    sample_makeDirs(path);
    snprintf(path, sizeof(path), "%s/upload", dir);
    sample_makeDirs(path);

    const char *readme =
        "open62541 Sample Server\n"
        "\n"
        "This directory is exposed through the OPC UA Part 20 file transfer.\n"
        "Use the Open/Read/Write/Close Methods of the FileType Objects and the\n"
        "CreateDirectory/CreateFile/Delete/MoveOrCopy Methods of the directories.\n";
    createFileIfMissing(dir, "README.txt", (const UA_Byte*)readme, strlen(readme));

    char csv[4096];
    size_t pos = (size_t)snprintf(csv, sizeof(csv), "Index;Value\n");
    for(int i = 0; i < 100 && pos < sizeof(csv); i++)
        pos += (size_t)snprintf(csv + pos, sizeof(csv) - pos, "%d;%d\n", i, i * i);
    createFileIfMissing(dir, "data/numbers.csv", (const UA_Byte*)csv,
                        pos < sizeof(csv) ? pos : sizeof(csv) - 1);

    /* 1 MiB of a deterministic pattern */
    const size_t largeSize = 1024 * 1024;
    UA_Byte *large = (UA_Byte*)UA_malloc(largeSize);
    if(large) {
        UA_UInt32 x = 62541;
        for(size_t i = 0; i < largeSize; i++) {
            x = x * 1103515245u + 12345u;
            large[i] = (UA_Byte)(x >> 16);
        }
        createFileIfMissing(dir, "data/large.bin", large, largeSize);
        UA_free(large);
    }
}

/* Registration starts a driver at once, the server is already running */
static UA_StatusCode
addFileDriver(UA_Driver *ftd, UA_Boolean readOnly) {
    UA_UInt32 maxScanDepth = 8, maxNodes = 10000;
    UA_StatusCode res =
        UA_KeyValueMap_setScalar(&ftd->params, UA_QUALIFIEDNAME(0, "max-scan-depth"),
                                 &maxScanDepth, &UA_TYPES[UA_TYPES_UINT32]);
    res |= UA_KeyValueMap_setScalar(&ftd->params, UA_QUALIFIEDNAME(0, "max-nodes"),
                                    &maxNodes, &UA_TYPES[UA_TYPES_UINT32]);
    res |= UA_KeyValueMap_setScalar(&ftd->params, UA_QUALIFIEDNAME(0, "namespace-index"),
                                    &sample.ns, &UA_TYPES[UA_TYPES_UINT16]);
    res |= UA_KeyValueMap_setScalar(&ftd->params, UA_QUALIFIEDNAME(0, "read-only"),
                                    &readOnly, &UA_TYPES[UA_TYPES_BOOLEAN]);
    if(res == UA_STATUSCODE_GOOD)
        res = UA_Server_addDriver(sample.server, ftd);
    if(res != UA_STATUSCODE_GOOD)
        ftd->free(ftd);
    return res;
}

UA_StatusCode
sample_mountFileTransfer(void) {
    UA_StatusCode res = sample_addFolder("FileTransfer", "FileTransfer",
                                         sampleId("SampleServer"));
    prepareFiles();
    if(res != UA_STATUSCODE_GOOD)
        return res;

    /* The directory tree */
    UA_FileTransferBackend backend;
    res = UA_FileTransferBackend_localDirectory(
        UA_STRING((char*)(uintptr_t)sample.filesDir), &backend);
    if(res != UA_STATUSCODE_GOOD)
        return res;
    UA_FileTransferNodeDescription description;
    memset(&description, 0, sizeof(description));
    description.nodeId = sampleId("FileTransfer.FileSystem");
    description.parentNodeId = sampleId("FileTransfer");
    description.browseName = UA_QUALIFIEDNAME(0, "FileSystem");
    UA_Driver *ftd = NULL;
    res = UA_FileTransferDriver_newDirectory(sample.server, &backend, &description,
                                             NULL, &ftd);
    if(res != UA_STATUSCODE_GOOD) {
        backend.file.clear(&backend.file);
        return res;
    }
    res = addFileDriver(ftd, false);
    if(res != UA_STATUSCODE_GOOD)
        return res;

    /* A standalone read-only file */
    char path[1024];
    snprintf(path, sizeof(path), "%s/README.txt", sample.filesDir);
    UA_FileTransferFileBackend fileBackend;
    res = UA_FileTransferFileBackend_localFile(UA_STRING(path), &fileBackend);
    if(res != UA_STATUSCODE_GOOD)
        return res;
    memset(&description, 0, sizeof(description));
    description.nodeId = sampleId("FileTransfer.ReadOnlyFile");
    description.parentNodeId = sampleId("FileTransfer");
    description.browseName = UA_QUALIFIEDNAME(sample.ns, "ReadOnlyFile");
    res = UA_FileTransferDriver_newFile(sample.server, &fileBackend, UA_STRING_NULL,
                                        &description, NULL, &ftd);
    if(res != UA_STATUSCODE_GOOD) {
        fileBackend.clear(&fileBackend);
        return res;
    }
    return addFileDriver(ftd, true);
}
#else
UA_StatusCode
sample_mountFileTransfer(void) {
    UA_LOG_WARNING(UA_Server_getConfig(sample.server)->logging, UA_LOGCATEGORY_APPLICATION,
                   "Built without UA_ENABLE_DRIVER_FILE_TRANSFER. No file transfer.");
    return UA_STATUSCODE_GOOD;
}
#endif

/**
 * LogObjects
 * ^^^^^^^^^^
 * The ServerLog below the Server Object captures the server log. The
 * SampleServerLog is an application LogObject with records for Method calls,
 * alarm changes and a heartbeat every ten seconds. Its records are mirrored
 * into the ServerLog. */

#ifdef UA_ENABLE_DRIVER_LOGOBJECT
static void
heartbeat(UA_Server *server, void *data) {
    char text[128];
    snprintf(text, sizeof(text), "Heartbeat, simulation tick %u",
             (unsigned)sample.tick);
    sample_logRecord(40, "Heartbeat", text);
}

static void
setLogParameter(const char *key, const void *value, const UA_DataType *type) {
    UA_KeyValueMap_setScalar(&sample.logDriver->params,
                             UA_QUALIFIEDNAME(0, (char*)(uintptr_t)key), value, type);
}

static UA_StatusCode
addLogProperty(const char *name, const void *value, const UA_DataType *type) {
    UA_VariableAttributes attr = UA_VariableAttributes_default;
    attr.displayName = UA_LOCALIZEDTEXT("", (char*)(uintptr_t)name);
    UA_Variant_setScalar(&attr.value, (void*)(uintptr_t)value, type);
    return UA_Server_addVariableNode(sample.server, UA_NODEID_NUMERIC(sample.ns, 0),
                                     sample.logObjectId, UA_NS0ID(HASPROPERTY),
                                     UA_QUALIFIEDNAME(0, (char*)(uintptr_t)name),
                                     UA_NS0ID(PROPERTYTYPE), attr, NULL, NULL);
}
#endif

void
sample_logRecord(UA_UInt16 severity, const char *source, const char *text) {
#ifdef UA_ENABLE_DRIVER_LOGOBJECT
    if(!sample.logDriver || UA_NodeId_isNull(&sample.logObjectId))
        return;
    UA_String sourceName = UA_STRING((char*)(uintptr_t)source);
    UA_LogRecord record;
    UA_LogRecord_init(&record);
    record.severity = severity;
    record.message = UA_LOCALIZEDTEXT("en-US", (char*)(uintptr_t)text);
    record.sourceName = &sourceName;
    UA_LogObjectDriver_addRecord(sample.logDriver, sample.logObjectId, &record);
#else
    (void)severity;
    (void)source;
    (void)text;
#endif
}

UA_StatusCode
sample_addLogObjects(void) {
#ifdef UA_ENABLE_DRIVER_LOGOBJECT
    UA_StatusCode res = UA_LogObjectDriver_new(NULL, &sample.logDriver);
    if(res != UA_STATUSCODE_GOOD)
        return res;
    /* Information and above only (Part 26, Table 9), see S-13 */
    UA_UInt32 serverLogRecords = 5000;
    setLogParameter("server-log-max-records", &serverLogRecords,
                    &UA_TYPES[UA_TYPES_UINT32]);
    UA_UInt16 serverLogSeverity = 51;
    setLogParameter("server-log-minimum-severity", &serverLogSeverity,
                    &UA_TYPES[UA_TYPES_UINT16]);
    res = UA_Server_addDriver(sample.server, sample.logDriver);
    if(res != UA_STATUSCODE_GOOD) {
        sample.logDriver->free(sample.logDriver);
        sample.logDriver = NULL;
        return res;
    }

    /* The driver serves every Object of the LogObjectType. It reads the
     * Properties when the Object is finished. One day of heartbeats and alarm
     * changes (about 500 per hour) fits, so that the records expire before
     * MaxRecords overflows. */
    sample.logObjectId = sampleId("SampleServerLog");
    UA_ObjectAttributes attr = UA_ObjectAttributes_default;
    attr.displayName = UA_LOCALIZEDTEXT("en-US", "SampleServerLog");
    attr.description = UA_LOCALIZEDTEXT("en-US", "Records of the sample server");
    res = UA_Server_addNode_begin(sample.server, UA_NODECLASS_OBJECT,
                                  sample.logObjectId, sampleId("SampleServer"),
                                  UA_NS0ID(ORGANIZES),
                                  UA_QUALIFIEDNAME(sample.ns, "SampleServerLog"),
                                  UA_NS0ID(LOGOBJECTTYPE), &attr,
                                  &UA_TYPES[UA_TYPES_OBJECTATTRIBUTES], NULL, NULL);
    if(res != UA_STATUSCODE_GOOD) {
        sample.logObjectId = UA_NODEID_NULL;
        return res;
    }
    UA_UInt32 maxRecords = 15000;
    res |= addLogProperty("MaxRecords", &maxRecords, &UA_TYPES[UA_TYPES_UINT32]);
    UA_Double maxStorageDuration = 24.0 * 3600.0 * 1000.0; /* One day */
    res |= addLogProperty("MaxStorageDuration", &maxStorageDuration,
                          &UA_TYPES[UA_TYPES_DURATION]);
    UA_UInt16 minimumSeverity = 1;
    res |= addLogProperty("MinimumSeverity", &minimumSeverity,
                          &UA_TYPES[UA_TYPES_UINT16]);
    res |= UA_Server_addNode_finish(sample.server, sample.logObjectId);
    if(res != UA_STATUSCODE_GOOD)
        return res;
    return UA_Server_addRepeatedCallback(sample.server, heartbeat, NULL,
                                         10000.0, NULL);
#else
    UA_LOG_WARNING(UA_Server_getConfig(sample.server)->logging,
                   UA_LOGCATEGORY_APPLICATION,
                   "Built without UA_ENABLE_DRIVER_LOGOBJECT. No LogObjects.");
    return UA_STATUSCODE_GOOD;
#endif
}

/**
 * Role-Based Access Control
 * ^^^^^^^^^^^^^^^^^^^^^^^^^
 * The nodes below SampleServer/AccessControl have explicit RolePermissions
 * or AccessRestrictions. All other nodes are accessible for every Session.
 *
 * - OperatorWritable: readable for everybody, writable for Operator
 * - EngineerOnly: visible and writable only for Engineer
 * - SecurityAdminOnly: visible and writable only for SecurityAdmin
 * - SigningRequired / EncryptionRequired: need a signed or encrypted channel
 * - OperatorCommand: Method callable by Operator
 *
 * ConfigureAdmin has all permissions on the nodes. */

#ifdef UA_ENABLE_RBAC

#define ROLE(name) UA_NODEID_NUMERIC(0, UA_NS0ID_WELLKNOWNROLE_##name)

static UA_StatusCode
addPermissions(const UA_NodeId node, const UA_NodeId role, UA_PermissionType p) {
    return UA_Server_addRolePermissions(sample.server, node, role, p, false, false);
}

static UA_StatusCode
addRestrictedVariable(const char *id, const char *name) {
    UA_VariableAttributes attr = UA_VariableAttributes_default;
    attr.displayName = UA_LOCALIZEDTEXT("en-US", (char*)(uintptr_t)name);
    attr.dataType = UA_TYPES[UA_TYPES_INT32].typeId;
    attr.accessLevel = SAMPLE_ACCESSLEVEL_RW;
    UA_Int32 value = 42;
    UA_Variant_setScalar(&attr.value, &value, &UA_TYPES[UA_TYPES_INT32]);
    return UA_Server_addVariableNode(sample.server, sampleId(id), sampleId("AccessControl"),
                                     UA_NS0ID(ORGANIZES),
                                     UA_QUALIFIEDNAME(sample.ns, (char*)(uintptr_t)name),
                                     UA_NS0ID(BASEDATAVARIABLETYPE), attr, NULL, NULL);
}

static UA_StatusCode
operatorCommandCallback(UA_Server *server, const UA_NodeId *sessionId,
                        void *sessionContext, const UA_NodeId *methodId,
                        void *methodContext, const UA_NodeId *objectId,
                        void *objectContext, size_t inputSize,
                        const UA_Variant *input, size_t outputSize,
                        UA_Variant *output) {
    sample_logRecord(80, "AccessControl", "OperatorCommand called");
    return UA_STATUSCODE_GOOD;
}

#endif

UA_StatusCode
sample_addAccessControlNodes(void) {
#ifdef UA_ENABLE_RBAC
    const UA_PermissionType readOnly = UA_PERMISSIONTYPE_BROWSE |
        UA_PERMISSIONTYPE_READ | UA_PERMISSIONTYPE_READROLEPERMISSIONS;
    const UA_PermissionType readWrite = readOnly | UA_PERMISSIONTYPE_WRITE;

    UA_StatusCode res = sample_addFolder("AccessControl", "AccessControl",
                                         sampleId("SampleServer"));

    res |= addRestrictedVariable("AccessControl.OperatorWritable", "OperatorWritable");
    const UA_NodeId operatorWritable = sampleId("AccessControl.OperatorWritable");
    res |= addPermissions(operatorWritable, ROLE(ANONYMOUS), readOnly);
    res |= addPermissions(operatorWritable, ROLE(AUTHENTICATEDUSER), readOnly);
    res |= addPermissions(operatorWritable, ROLE(OPERATOR), readWrite);
    res |= addPermissions(operatorWritable, ROLE(CONFIGUREADMIN), UA_PERMISSIONTYPE_ALL);

    res |= addRestrictedVariable("AccessControl.EngineerOnly", "EngineerOnly");
    const UA_NodeId engineerOnly = sampleId("AccessControl.EngineerOnly");
    res |= addPermissions(engineerOnly, ROLE(ENGINEER), readWrite);
    res |= addPermissions(engineerOnly, ROLE(CONFIGUREADMIN), UA_PERMISSIONTYPE_ALL);

    res |= addRestrictedVariable("AccessControl.SecurityAdminOnly", "SecurityAdminOnly");
    const UA_NodeId securityAdminOnly = sampleId("AccessControl.SecurityAdminOnly");
    res |= addPermissions(securityAdminOnly, ROLE(SECURITYADMIN), readWrite);

    res |= addRestrictedVariable("AccessControl.SigningRequired", "SigningRequired");
    res |= addRestrictedVariable("AccessControl.EncryptionRequired", "EncryptionRequired");

    /* Servers without AccessRestrictions support reject the attribute
     * (Bad_AttributeIdInvalid). The two Variables stay unrestricted then. */
    UA_StatusCode ar =
        UA_Server_writeAccessRestrictions(sample.server,
                                          sampleId("AccessControl.SigningRequired"),
                                          UA_ACCESSRESTRICTIONTYPE_SIGNINGREQUIRED);
    if(ar == UA_STATUSCODE_GOOD)
        ar = UA_Server_writeAccessRestrictions(sample.server,
                                               sampleId("AccessControl.EncryptionRequired"),
                                               UA_ACCESSRESTRICTIONTYPE_ENCRYPTIONREQUIRED);
    if(ar != UA_STATUSCODE_GOOD)
        UA_LOG_WARNING(UA_Server_getConfig(sample.server)->logging,
                       UA_LOGCATEGORY_APPLICATION,
                       "No AccessRestrictions (%s). SigningRequired and "
                       "EncryptionRequired are not restricted.",
                       UA_StatusCode_name(ar));

    UA_MethodAttributes mattr = UA_MethodAttributes_default;
    mattr.displayName = UA_LOCALIZEDTEXT("en-US", "OperatorCommand");
    mattr.description = UA_LOCALIZEDTEXT("en-US", "Callable by the Operator Role");
    mattr.executable = true;
    mattr.userExecutable = true;
    const UA_NodeId command = sampleId("AccessControl.OperatorCommand");
    res |= UA_Server_addMethodNode(sample.server, command, sampleId("AccessControl"),
                                   UA_NS0ID(HASCOMPONENT),
                                   UA_QUALIFIEDNAME(sample.ns, "OperatorCommand"),
                                   mattr, operatorCommandCallback, 0, NULL, 0, NULL,
                                   NULL, NULL);
    res |= addPermissions(command, ROLE(ANONYMOUS), UA_PERMISSIONTYPE_BROWSE);
    res |= addPermissions(command, ROLE(AUTHENTICATEDUSER), UA_PERMISSIONTYPE_BROWSE);
    res |= addPermissions(command, ROLE(OPERATOR),
                          UA_PERMISSIONTYPE_BROWSE | UA_PERMISSIONTYPE_CALL);
    res |= addPermissions(command, ROLE(CONFIGUREADMIN), UA_PERMISSIONTYPE_ALL);
    return res;
#else
    UA_LOG_WARNING(UA_Server_getConfig(sample.server)->logging,
                   UA_LOGCATEGORY_APPLICATION,
                   "Built without UA_ENABLE_RBAC. No Role-Based Access Control.");
    return UA_STATUSCODE_GOOD;
#endif
}
