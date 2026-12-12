/* This work is licensed under a Creative Commons CCZero 1.0 Universal License.
 * See http://creativecommons.org/publicdomain/zero/1.0/ for more information. */

/* Historical access, file transfer (Part 20) and the nodes that demonstrate
 * the Role-Based Access Control (Part 18). */

#include <open62541/server.h>

#include <stdio.h>
#include <string.h>

#include "sample_server.h"
#include "sample_util.h"

/**
 * Historical Access
 * ^^^^^^^^^^^^^^^^^
 * SampleServer/History (``ns=2;s=History.<Name>``):
 *
 * - Counter (UInt32) and Sine (Double) store every value that the simulation
 *   writes (addressspace.c), one per SimulationInterval.
 * - Writable (Double) stores the values written by clients and supports
 *   HistoryUpdate (insert, replace, update, delete raw).
 *
 * The backend keeps the values in memory (main.c), so the history is lost
 * when the server stops. A HistoryRead response holds at most 1000 values,
 * the rest follows with a ContinuationPoint. */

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
 * FileDirectoryType Object ``FileTransfer/FileSystem``. Its files are FileType
 * Objects, its directories FileDirectoryType Objects (BrowseNames and NodeIds
 * in namespace 2).
 *
 * - Directory Methods: CreateDirectory, CreateFile, Delete, MoveOrCopy
 * - File Methods: Open (Read 0x1, Write 0x2, EraseExisting 0x4, Append 0x8),
 *   Close, Read, Write, GetPosition, SetPosition
 * - Prepared content: README.txt, data/numbers.csv, data/large.bin (1 MiB for
 *   chunked transfers) and the empty upload/. Existing files are kept.
 * - ``FileTransfer/ReadOnlyFile`` exposes README.txt read-only.
 *
 * The scan of the directory is limited to 8 levels and 10000 nodes. The other
 * limits (open handles, read length) are the defaults of the driver. */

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
 * Role-Based Access Control
 * ^^^^^^^^^^^^^^^^^^^^^^^^^
 * The nodes below SampleServer/AccessControl have explicit RolePermissions
 * or AccessRestrictions. All other nodes are accessible for every Session
 * (security.c). The users are in security.c.
 *
 * ==================  ======================  ================================
 * Node                Anonymous, Authent.     Permitted Role
 * ==================  ======================  ================================
 * OperatorWritable    Browse, Read            Operator: + Write
 * EngineerOnly        not visible             Engineer: Browse, Read, Write
 * SecurityAdminOnly   not visible             SecurityAdmin: Browse, Read, Write
 * SigningRequired     all                     AccessRestriction SigningRequired
 * EncryptionRequired  all                     AccessRestriction EncryptionRequired
 * OperatorCommand     Browse                  Operator: + Call
 * ==================  ======================  ================================
 *
 * ConfigureAdmin (user ``admin``) has all permissions on OperatorWritable,
 * EngineerOnly and OperatorCommand. The RolePermissions and
 * UserRolePermissions Attributes can be read.
 *
 * With AccessRestrictions support, SigningRequired returns
 * Bad_SecurityModeInsufficient on a None channel and EncryptionRequired on
 * every channel without SignAndEncrypt. A server without the support rejects
 * the attribute, then both Variables stay unrestricted. */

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
    UA_LOG_INFO(UA_Server_getConfig(server)->logging, UA_LOGCATEGORY_APPLICATION,
                "OperatorCommand called");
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

    /* Rejected (Bad_AttributeIdInvalid) without AccessRestrictions support */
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
