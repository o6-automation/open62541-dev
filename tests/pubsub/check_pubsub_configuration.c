/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/.
 *
 * Copyright (c) 2020 Siemens AG (Author: Thomas Fischer)
 */

#include <open62541/server_config_default.h>
#include <open62541/server_pubsub.h>
#include "../common.h"

#include "ua_pubsub.h"
#include "ua_server_internal.h"

#include <check.h>
#include <stdlib.h>

UA_Server *server = NULL;

static void setup(void) {
    server = UA_Server_new();
    ck_assert(server != NULL);
    UA_ServerConfig *config = UA_Server_getConfig(server);
    UA_ServerConfig_setDefault(config);

    UA_Server_run_startup(server);
}

static void teardown(void) {
#ifdef UA_ENABLE_MALLOC_SINGLETON
    /* A failed assertion can leave the test before the hooks are reset */
    UA_mallocSingleton = malloc;
    UA_callocSingleton = calloc;
#endif
    UA_Server_run_shutdown(server);
    UA_Server_delete(server);
}

START_TEST(AddPublisherUsingBinaryFile) {
    UA_ByteString publisherConfiguration = loadFile("../../tests/pubsub/check_publisher_configuration.bin");
    ck_assert(publisherConfiguration.length > 0);
    lockServer(server);
    UA_StatusCode retVal = UA_PubSubManager_loadPubSubConfigFromByteString(server, publisherConfiguration);
    unlockServer(server);
    ck_assert_int_eq(retVal, UA_STATUSCODE_GOOD);
    UA_PubSubConnection *connection;
    UA_WriterGroup *writerGroup;
    UA_DataSetWriter *dataSetWriter;
    size_t connectionCount = 0;
    size_t writerGroupCount = 0;
    size_t dataSetWriterCount = 0;
    UA_String tmp;
    TAILQ_FOREACH(connection, &server->pubSubManager.connections, listEntry) {
        connectionCount++;
        tmp = UA_STRING("UADP Connection 1");
        ck_assert(UA_String_equal(&tmp, &connection->config.name));
        LIST_FOREACH(writerGroup, &connection->writerGroups, listEntry){
            writerGroupCount++;
            tmp = UA_STRING("Demo WriterGroup");
            ck_assert(UA_String_equal(&tmp, &writerGroup->config.name));
            LIST_FOREACH(dataSetWriter, &writerGroup->writers, listEntry){
                dataSetWriterCount++;
                tmp = UA_STRING("Demo DataSetWriter");
                ck_assert(UA_String_equal(&tmp, &dataSetWriter->config.name));
            }
        }
    }
    ck_assert_uint_eq(connectionCount, 1);
    ck_assert_uint_eq(writerGroupCount, 1);
    ck_assert_uint_eq(dataSetWriterCount, 1);
    UA_ByteString_clear(&publisherConfiguration);
} END_TEST

START_TEST(AddSubscriberUsingBinaryFile) {
    UA_ByteString subscriberConfiguration = loadFile("../../tests/pubsub/check_subscriber_configuration.bin");
    ck_assert(subscriberConfiguration.length > 0);
    lockServer(server);
    UA_StatusCode retVal = UA_PubSubManager_loadPubSubConfigFromByteString(server, subscriberConfiguration);
    unlockServer(server);
    ck_assert_int_eq(retVal, UA_STATUSCODE_GOOD);
    UA_PubSubConnection *connection;
    UA_ReaderGroup *readerGroup;
    UA_DataSetReader *dataSetReader;
    size_t connectionCount = 0;
    size_t readerGroupCount = 0;
    size_t dataSetReaderCount = 0;
    UA_String tmp;
    TAILQ_FOREACH(connection, &server->pubSubManager.connections, listEntry) {
        connectionCount++;
        tmp = UA_STRING("UDPMC Connection 1");
        ck_assert(UA_String_equal(&tmp, &connection->config.name));
        LIST_FOREACH(readerGroup, &connection->readerGroups, listEntry){
            readerGroupCount++;
            tmp = UA_STRING("ReaderGroup1");
            ck_assert(UA_String_equal(&tmp, &readerGroup->config.name));
            LIST_FOREACH(dataSetReader, &readerGroup->readers, listEntry){
                dataSetReaderCount++;
                tmp = UA_STRING("DataSet Reader 1");
                ck_assert(UA_String_equal(&tmp, &dataSetReader->config.name));
            }
        }
    }
    ck_assert_uint_eq(connectionCount, 1);
    ck_assert_uint_eq(readerGroupCount, 1);
    ck_assert_uint_eq(dataSetReaderCount, 1);
    UA_ByteString_clear(&subscriberConfiguration);
} END_TEST

/* Load the subscriber-only configuration. It has no PublishedDataSets and its
 * connection has no WriterGroups. So several arrays are of length zero. */
static void
loadSubscriberOnlyConfiguration(void) {
    UA_ByteString subscriberConfiguration =
        loadFile("../../tests/pubsub/check_subscriber_configuration.bin");
    ck_assert(subscriberConfiguration.length > 0);
    lockServer(server);
    UA_StatusCode retVal =
        UA_PubSubManager_loadPubSubConfigFromByteString(server, subscriberConfiguration);
    unlockServer(server);
    ck_assert_int_eq(retVal, UA_STATUSCODE_GOOD);
    UA_ByteString_clear(&subscriberConfiguration);
}

/* Zero-length arrays have to be encoded as empty arrays and not as null
 * arrays. Otherwise the "empty" information gets lost in the round-trip. */
START_TEST(SaveSubscriberOnlyConfiguration) {
    loadSubscriberOnlyConfiguration();

    UA_ByteString savedConfiguration = UA_BYTESTRING_NULL;
    lockServer(server);
    UA_StatusCode retVal =
        UA_PubSubManager_getEncodedPubSubConfiguration(server, &savedConfiguration);
    unlockServer(server);
    ck_assert_int_eq(retVal, UA_STATUSCODE_GOOD);
    ck_assert_uint_gt(savedConfiguration.length, 0);

    /* Decode the saved configuration again */
    UA_ExtensionObject container;
    UA_ExtensionObject_init(&container);
    retVal = UA_decodeBinary(&savedConfiguration, &container,
                             &UA_TYPES[UA_TYPES_EXTENSIONOBJECT], NULL);
    ck_assert_int_eq(retVal, UA_STATUSCODE_GOOD);
    ck_assert_int_eq(container.encoding, UA_EXTENSIONOBJECT_DECODED);
    ck_assert_ptr_eq((void*)(uintptr_t)container.content.decoded.type,
                     (void*)(uintptr_t)&UA_TYPES[UA_TYPES_UABINARYFILEDATATYPE]);

    UA_UABinaryFileDataType *binFile =
        (UA_UABinaryFileDataType*)container.content.decoded.data;
    ck_assert(UA_Variant_hasScalarType(&binFile->body,
                                       &UA_TYPES[UA_TYPES_PUBSUBCONFIGURATIONDATATYPE]));
    UA_PubSubConfigurationDataType *config =
        (UA_PubSubConfigurationDataType*)binFile->body.data;

    /* No PublishedDataSets, but an empty and not a null array */
    ck_assert_uint_eq(config->publishedDataSetsSize, 0);
    ck_assert_ptr_ne(config->publishedDataSets, NULL);

    /* The connection has no WriterGroups, but again an empty array */
    ck_assert_uint_eq(config->connectionsSize, 1);
    ck_assert_uint_eq(config->connections[0].writerGroupsSize, 0);
    ck_assert_ptr_ne(config->connections[0].writerGroups, NULL);
    ck_assert_uint_eq(config->connections[0].readerGroupsSize, 1);

    UA_ExtensionObject_clear(&container);
    UA_ByteString_clear(&savedConfiguration);
} END_TEST

#ifdef UA_ENABLE_MALLOC_SINGLETON
/* calloc is allowed to return NULL when zero elements are requested. Zephyr's
 * k_calloc does this, as do many arena allocators. Emulate that behavior to
 * ensure zero-length arrays never get mistaken for an allocation failure. */
static void *
callocFailingOnZero(size_t nelem, size_t elsize) {
    if(nelem == 0 || elsize == 0)
        return NULL;
    return calloc(nelem, elsize);
}

START_TEST(ConfigurationWithStrictCalloc) {
    UA_callocSingleton = callocFailingOnZero;

    loadSubscriberOnlyConfiguration();

    UA_ByteString savedConfiguration = UA_BYTESTRING_NULL;
    lockServer(server);
    UA_StatusCode retVal =
        UA_PubSubManager_getEncodedPubSubConfiguration(server, &savedConfiguration);
    unlockServer(server);

    UA_callocSingleton = calloc;

    ck_assert_int_eq(retVal, UA_STATUSCODE_GOOD);
    ck_assert_uint_gt(savedConfiguration.length, 0);
    UA_ByteString_clear(&savedConfiguration);
} END_TEST

/* Counts down to the allocation that fails. Zero disables the failure, so only
 * a single allocation fails. */
static size_t allocationsUntilFailure = 0;

static UA_Boolean
allocationFails(void) {
    return (allocationsUntilFailure > 0 && --allocationsUntilFailure == 0);
}

static void *
mallocFailingOnce(size_t size) {
    return allocationFails() ? NULL : malloc(size);
}

static void *
callocFailingOnce(size_t nelem, size_t elsize) {
    return allocationFails() ? NULL : calloc(nelem, elsize);
}

static UA_StatusCode
saveConfiguration(UA_ByteString *savedConfiguration) {
    UA_ByteString_init(savedConfiguration);
    lockServer(server);
    UA_StatusCode retVal =
        UA_PubSubManager_getEncodedPubSubConfiguration(server, savedConfiguration);
    unlockServer(server);
    return retVal;
}

/* Fail every allocation of the export once. The export has to report the error
 * and must neither crash nor return an incomplete configuration. */
static void
saveWithFailingAllocations(void) {
    UA_ByteString expected;
    ck_assert_int_eq(saveConfiguration(&expected), UA_STATUSCODE_GOOD);
    ck_assert_uint_gt(expected.length, 0);

    size_t failed = 0;
    while(true) {
        UA_ByteString savedConfiguration;
        allocationsUntilFailure = failed + 1;
        UA_mallocSingleton = mallocFailingOnce;
        UA_callocSingleton = callocFailingOnce;
        UA_StatusCode retVal = saveConfiguration(&savedConfiguration);
        UA_mallocSingleton = malloc;
        UA_callocSingleton = calloc;

        /* All allocations succeeded. The sweep is complete. */
        if(allocationsUntilFailure > 0) {
            allocationsUntilFailure = 0;
            ck_assert_int_eq(retVal, UA_STATUSCODE_GOOD);
            ck_assert(UA_ByteString_equal(&savedConfiguration, &expected));
            UA_ByteString_clear(&savedConfiguration);
            break;
        }

        failed++;
        ck_assert_msg(retVal == UA_STATUSCODE_BADOUTOFMEMORY,
                      "Allocation %u failed, but the export returned %s",
                      (unsigned)failed, UA_StatusCode_name(retVal));
        UA_ByteString_clear(&savedConfiguration);
    }

    ck_assert_uint_gt(failed, 0);
    UA_ByteString_clear(&expected);
}

START_TEST(SavePublisherWithFailingAllocations) {
    UA_ByteString publisherConfiguration =
        loadFile("../../tests/pubsub/check_publisher_configuration.bin");
    ck_assert(publisherConfiguration.length > 0);
    lockServer(server);
    UA_StatusCode retVal =
        UA_PubSubManager_loadPubSubConfigFromByteString(server, publisherConfiguration);
    unlockServer(server);
    ck_assert_int_eq(retVal, UA_STATUSCODE_GOOD);
    UA_ByteString_clear(&publisherConfiguration);

    saveWithFailingAllocations();
} END_TEST

START_TEST(SaveSubscriberWithFailingAllocations) {
    loadSubscriberOnlyConfiguration();
    saveWithFailingAllocations();
} END_TEST
#endif

int main(void) {
    TCase *tc_pubsub_file_configuration = tcase_create("File Configuration");
    tcase_add_checked_fixture(tc_pubsub_file_configuration, setup, teardown);
    tcase_add_test(tc_pubsub_file_configuration, AddPublisherUsingBinaryFile);
    tcase_add_test(tc_pubsub_file_configuration, AddSubscriberUsingBinaryFile);
    tcase_add_test(tc_pubsub_file_configuration, SaveSubscriberOnlyConfiguration);
#ifdef UA_ENABLE_MALLOC_SINGLETON
    tcase_add_test(tc_pubsub_file_configuration, ConfigurationWithStrictCalloc);
    tcase_add_test(tc_pubsub_file_configuration, SavePublisherWithFailingAllocations);
    tcase_add_test(tc_pubsub_file_configuration, SaveSubscriberWithFailingAllocations);
#endif

    Suite *s = suite_create("PubSub file configuration");
    suite_add_tcase(s, tc_pubsub_file_configuration);

    SRunner *sr = srunner_create(s);
    srunner_set_fork_status(sr, CK_NOFORK);
    srunner_run_all(sr,CK_NORMAL);
    int number_failed = srunner_ntests_failed(sr);
    srunner_free(sr);
    return (number_failed == 0) ? EXIT_SUCCESS : EXIT_FAILURE;
}
