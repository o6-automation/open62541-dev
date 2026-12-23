/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

/* The initial configuration of a namespace zero that the server does not
 * generate (UA_NAMESPACE_ZERO=NONE), but finds in the nodestore. */

#include <open62541/server.h>
#include <open62541/server_config_default.h>
#include <open62541/plugin/nodestore.h>

#include <check.h>
#include <stdlib.h>
#include <string.h>

static UA_UInt32 warnings;

static void
countWarnings(void *context, UA_LogLevel level, UA_LogCategory category,
              const char *msg, va_list args) {
    if(level >= UA_LOGLEVEL_WARNING && strstr(msg, "NS0 configuration"))
        warnings++;
}

/* Raw insertion, so that no other node of namespace zero is needed */
static void
insertNode(UA_ServerConfig *config, UA_UInt32 id, UA_NodeClass nodeClass,
           const UA_Variant *value) {
    UA_Nodestore *ns = config->nodestore;
    UA_Node *node = ns->newNode(ns, nodeClass);
    ck_assert_ptr_nonnull(node);
    node->head.nodeId = UA_NODEID_NUMERIC(0, id);
    node->head.browseName = UA_QUALIFIEDNAME_ALLOC(0, "Node");
    if(nodeClass == UA_NODECLASS_VARIABLE) {
        node->variableNode.valueRank = UA_VALUERANK_ANY;
        node->variableNode.accessLevel = UA_ACCESSLEVELMASK_READ | UA_ACCESSLEVELMASK_WRITE;
    }
    if(value) {
        UA_DataValue *dv = &node->variableNode.valueSource.internal.value;
        dv->hasValue = true;
        ck_assert_uint_eq(UA_Variant_copy(value, &dv->value), UA_STATUSCODE_GOOD);
        node->variableNode.dataType = value->type->typeId;
    }
    ck_assert_uint_eq(ns->insertNode(ns, node, NULL), UA_STATUSCODE_GOOD);
}

static UA_ServerConfig config;

static void
prepareConfig(void) {
    memset(&config, 0, sizeof(config));
    ck_assert_uint_eq(UA_ServerConfig_setDefault(&config), UA_STATUSCODE_GOOD);
    config.tcpEnabled = false;
#ifdef UA_ENABLE_PUBSUB
    config.pubsubEnabled = false;
#endif
    config.logging->log = countWarnings;
    warnings = 0;
}

static UA_Boolean
exists(UA_Server *server, UA_UInt32 id) {
    UA_NodeClass nc;
    return UA_Server_readNodeClass(server, UA_NODEID_NUMERIC(0, id), &nc) ==
        UA_STATUSCODE_GOOD;
}

static UA_DataValue
readValue(UA_Server *server, UA_UInt32 id) {
    UA_ReadValueId rvi;
    UA_ReadValueId_init(&rvi);
    rvi.nodeId = UA_NODEID_NUMERIC(0, id);
    rvi.attributeId = UA_ATTRIBUTEID_VALUE;
    return UA_Server_read(server, &rvi, UA_TIMESTAMPSTORETURN_SOURCE);
}

/* Variables without a value get the value of the server */
START_TEST(valuesAreSet) {
    prepareConfig();
    insertNode(&config, UA_NS0ID_SERVER_SERVERCAPABILITIES_MAXBROWSECONTINUATIONPOINTS,
               UA_NODECLASS_VARIABLE, NULL);
    insertNode(&config, UA_NS0ID_SERVER_SERVERCAPABILITIES_LOCALEIDARRAY,
               UA_NODECLASS_VARIABLE, NULL);
    insertNode(&config, UA_NS0ID_SERVER_SERVERDIAGNOSTICS_ENABLEDFLAG,
               UA_NODECLASS_VARIABLE, NULL);
    UA_Server *server = UA_Server_newWithConfig(&config);
    ck_assert_ptr_nonnull(server);

    UA_DataValue dv = readValue(server,
        UA_NS0ID_SERVER_SERVERCAPABILITIES_MAXBROWSECONTINUATIONPOINTS);
    ck_assert(UA_Variant_hasScalarType(&dv.value, &UA_TYPES[UA_TYPES_UINT16]));
    ck_assert_uint_gt(*(UA_UInt16*)dv.value.data, 0);
    UA_DataValue_clear(&dv);

    dv = readValue(server, UA_NS0ID_SERVER_SERVERCAPABILITIES_LOCALEIDARRAY);
    ck_assert(UA_Variant_hasArrayType(&dv.value, &UA_TYPES[UA_TYPES_LOCALEID]));
    ck_assert_uint_eq(dv.value.arrayLength, 1);
    UA_DataValue_clear(&dv);

    /* Clients must not switch the diagnostics */
    UA_Byte accessLevel = 0;
    ck_assert_uint_eq(UA_Server_readAccessLevel(server,
        UA_NODEID_NUMERIC(0, UA_NS0ID_SERVER_SERVERDIAGNOSTICS_ENABLEDFLAG),
        &accessLevel), UA_STATUSCODE_GOOD);
    ck_assert_uint_eq(accessLevel, UA_ACCESSLEVELMASK_READ);
    UA_Server_delete(server);
} END_TEST

/* A value of the external namespace zero that differs is replaced */
START_TEST(valueIsReplaced) {
    prepareConfig();
    UA_UInt16 history = 7;
    UA_Variant v;
    UA_Variant_init(&v);
    UA_Variant_setScalar(&v, &history, &UA_TYPES[UA_TYPES_UINT16]);
    insertNode(&config, UA_NS0ID_SERVER_SERVERCAPABILITIES_MAXHISTORYCONTINUATIONPOINTS,
               UA_NODECLASS_VARIABLE, &v);
    UA_Server *server = UA_Server_newWithConfig(&config);
    ck_assert_ptr_nonnull(server);
    UA_DataValue dv = readValue(server,
        UA_NS0ID_SERVER_SERVERCAPABILITIES_MAXHISTORYCONTINUATIONPOINTS);
    ck_assert(UA_Variant_hasScalarType(&dv.value, &UA_TYPES[UA_TYPES_UINT16]));
    ck_assert_uint_eq(*(UA_UInt16*)dv.value.data, 0);
    UA_DataValue_clear(&dv);
    UA_Server_delete(server);
} END_TEST

/* Nodes of functions that the server does not implement are removed */
START_TEST(unsupportedNodesAreRemoved) {
    prepareConfig();
    /* Children are found through the HierarchicalReferences */
    insertNode(&config, UA_NS0ID_HIERARCHICALREFERENCES, UA_NODECLASS_REFERENCETYPE, NULL);
    insertNode(&config, UA_NS0ID_SERVER_REQUESTSERVERSTATECHANGE, UA_NODECLASS_METHOD, NULL);
    insertNode(&config, UA_NS0ID_USERMANAGEMENT, UA_NODECLASS_OBJECT, NULL);
    insertNode(&config, UA_NS0ID_SERVER_NAMESPACES, UA_NODECLASS_OBJECT, NULL);
    UA_Server *server = UA_Server_newWithConfig(&config);
    ck_assert_ptr_nonnull(server);
    ck_assert(!exists(server, UA_NS0ID_SERVER_REQUESTSERVERSTATECHANGE));
    ck_assert(!exists(server, UA_NS0ID_USERMANAGEMENT));
    ck_assert(exists(server, UA_NS0ID_SERVER_NAMESPACES));
    UA_Server_delete(server);
} END_TEST

/* A missing node is no reason for a warning and is not created */
START_TEST(missingNodesStayMissing) {
    prepareConfig();
    UA_Server *server = UA_Server_newWithConfig(&config);
    ck_assert_ptr_nonnull(server);
    ck_assert(!exists(server, UA_NS0ID_SERVER_SERVERCAPABILITIES_LOCALEIDARRAY));
    ck_assert(!exists(server, UA_NS0ID_SERVER_SERVERREDUNDANCY_REDUNDANCYSUPPORT));
    ck_assert_uint_eq(warnings, 0);
    UA_Server_delete(server);
} END_TEST

int main(void) {
    Suite *s = suite_create("External namespace zero");
    TCase *tc = tcase_create("configuration");
    tcase_add_test(tc, valuesAreSet);
    tcase_add_test(tc, valueIsReplaced);
    tcase_add_test(tc, unsupportedNodesAreRemoved);
    tcase_add_test(tc, missingNodesStayMissing);
    suite_add_tcase(s, tc);
    SRunner *sr = srunner_create(s);
    srunner_set_fork_status(sr, CK_NOFORK);
    srunner_run_all(sr, CK_NORMAL);
    int failed = srunner_ntests_failed(sr);
    srunner_free(sr);
    return failed ? EXIT_FAILURE : EXIT_SUCCESS;
}
