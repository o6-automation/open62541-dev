/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

#include <open62541/plugin/eventloop.h>
#include <open62541/plugin/log_stdout.h>
#include "open62541/types.h"
#include "open62541/types_generated.h"

#include "testing_clock.h"
#include <time.h>
#include <stdlib.h>
#include <check.h>

#if defined(UA_ARCHITECTURE_POSIX) && !defined(UA_ARCHITECTURE_LWIP)
# include "testing_loopback.h"
# include <fcntl.h>
# include <pthread.h>
#endif

#ifdef UA_ARCHITECTURE_WIN32
# define UA_TEST_EVENTLOOP_NEW UA_EventLoop_new_WIN32
# define UA_TEST_TCP_MANAGER_NEW UA_ConnectionManager_new_WIN32_TCP
#else
# define UA_TEST_EVENTLOOP_NEW UA_EventLoop_new_POSIX
# define UA_TEST_TCP_MANAGER_NEW UA_ConnectionManager_new_POSIX_TCP
#endif

static UA_EventLoop *el;
static UA_ConnectionManager *cm;
static unsigned connCount;
static char *testMsg = "open62541";
static uintptr_t clientId;
static UA_Boolean received;
static UA_UInt16 listenPort;

static void setupEL(void) {
#if defined(UA_ARCHITECTURE_LWIP)
    el = UA_EventLoop_new_LWIP(UA_Log_Stdout, NULL);
    cm = UA_ConnectionManager_new_LWIP_TCP(UA_STRING("tcpCM"));
    el->registerEventSource(el, &cm->eventSource);
#elif defined(UA_ARCHITECTURE_POSIX) || defined(UA_ARCHITECTURE_WIN32)
    el = UA_TEST_EVENTLOOP_NEW(UA_Log_Stdout);
    cm = UA_TEST_TCP_MANAGER_NEW(UA_STRING("tcpCM"));
    /* Set up the TCP EventLoop parameters */
    UA_UInt32 maxSockets = 2; /* Max number of server sockets (default: 0 -> unbounded) */
    UA_KeyValueMap_setScalar(&cm->eventSource.params, UA_QUALIFIEDNAME(0, "max-connections"),
                             (void *)&maxSockets, &UA_TYPES[UA_TYPES_UINT32]);
    el->registerEventSource(el, &cm->eventSource);
#else
#error Add other EventLoop implementations here
#endif
}

static void
connectionCallback(UA_ConnectionManager *cm, uintptr_t connectionId,
                   void *application, void **connectionContext,
                   UA_ConnectionState status,
                   const UA_KeyValueMap *params,
                   UA_ByteString msg) {
    if(status == UA_CONNECTIONSTATE_CLOSING) {
        UA_LOG_DEBUG(UA_Log_Stdout, UA_LOGCATEGORY_APPLICATION,
                     "Closing connection %u", (unsigned)connectionId);
    } else {
        if(msg.length == 0) {
            UA_LOG_DEBUG(UA_Log_Stdout, UA_LOGCATEGORY_APPLICATION,
                         "Opening connection %u", (unsigned)connectionId);
        } else {
            UA_LOG_DEBUG(UA_Log_Stdout, UA_LOGCATEGORY_APPLICATION,
                         "Received a message of length %u", (unsigned)msg.length);
        }
    }

    const UA_UInt16 *boundPort = (const UA_UInt16*)UA_KeyValueMap_getScalar(
        params, UA_QUALIFIEDNAME(0, "listen-port"), &UA_TYPES[UA_TYPES_UINT16]);
    if(boundPort)
        listenPort = *boundPort;

    if(*connectionContext != NULL)
        clientId = connectionId;
    if(msg.length == 0 && status == UA_CONNECTIONSTATE_ESTABLISHED)
        connCount++;

    if(status == UA_CONNECTIONSTATE_CLOSING)
        connCount--;

    if(msg.length > 0) {
        UA_ByteString rcv = UA_BYTESTRING(testMsg);
        ck_assert(UA_String_equal(&msg, &rcv));
        received = true;
    }
}

START_TEST(listenTCP) {
    setupEL();
    el->start(el);

    UA_UInt16 port = 0;
    UA_Boolean listen = true;

    UA_KeyValuePair params[2];
    params[0].key = UA_QUALIFIEDNAME(0, "port");
    UA_Variant_setScalar(&params[0].value, &port, &UA_TYPES[UA_TYPES_UINT16]);
    params[1].key = UA_QUALIFIEDNAME(0, "listen");
    UA_Variant_setScalar(&params[1].value, &listen, &UA_TYPES[UA_TYPES_BOOLEAN]);

    UA_KeyValueMap paramsMap;
    paramsMap.map = params;
    paramsMap.mapSize = 2;

    ck_assert_uint_eq(connCount, 0);

    UA_StatusCode retval = cm->openConnection(cm, &paramsMap, NULL, NULL, connectionCallback);

    ck_assert_int_eq(retval, UA_STATUSCODE_GOOD);
    ck_assert(connCount > 0);

#if !defined(UA_ARCHITECTURE_LWIP)
    port = 0;
    /* Depending on IPv4/IPv6 availability, the first open may consume one or two
     * socket slots. Keep opening on new ports until the configured limit is hit. */
    retval = cm->openConnection(cm, &paramsMap, NULL, NULL, connectionCallback);

    if(retval == UA_STATUSCODE_GOOD) {
        port = 0;
        retval = cm->openConnection(cm, &paramsMap, NULL, NULL, connectionCallback);
    }

    ck_assert_int_ne(retval, UA_STATUSCODE_GOOD);
#endif

    for(size_t i = 0; i < 10; i++) {
        UA_DateTime next = el->run(el, 1);
        UA_fakeSleep((UA_UInt32)((next - UA_DateTime_now()) / UA_DATETIME_MSEC));
    }

    /* Stop the EventLoop */
    int max_stop_iteration_count = 1000;
    int iteration = 0;
    el->stop(el);
    while(el->state != UA_EVENTLOOPSTATE_STOPPED &&
          iteration < max_stop_iteration_count) {
        UA_DateTime next = el->run(el, 1);
        UA_fakeSleep((UA_UInt32)((next - UA_DateTime_now()) / UA_DATETIME_MSEC));
        iteration++;
    }
    el->free(el);
    el = NULL;

    ck_assert_uint_eq(connCount, 0);
} END_TEST

START_TEST(listenTCPAddressArrayUsesPerElementLength) {
    setupEL();
    el->start(el);

    UA_UInt16 port = 0;
    UA_Boolean listen = true;
    UA_Boolean validate = true;
    char tooLong[600];
    char shortAddressBacking[600] = "127.0.0.1";
    memset(tooLong, 'A', sizeof(tooLong));
    UA_String addresses[2] = {
        {sizeof(tooLong), (UA_Byte*)tooLong},
        {strlen(shortAddressBacking), (UA_Byte*)shortAddressBacking}
    };

    UA_KeyValuePair params[4];
    params[0].key = UA_QUALIFIEDNAME(0, "port");
    UA_Variant_setScalar(&params[0].value, &port, &UA_TYPES[UA_TYPES_UINT16]);
    params[1].key = UA_QUALIFIEDNAME(0, "listen");
    UA_Variant_setScalar(&params[1].value, &listen, &UA_TYPES[UA_TYPES_BOOLEAN]);
    params[2].key = UA_QUALIFIEDNAME(0, "validate");
    UA_Variant_setScalar(&params[2].value, &validate, &UA_TYPES[UA_TYPES_BOOLEAN]);
    params[3].key = UA_QUALIFIEDNAME(0, "address");
    UA_Variant_setArray(&params[3].value, addresses, 2,
                        &UA_TYPES[UA_TYPES_STRING]);
    UA_KeyValueMap paramsMap = {4, params};

    UA_StatusCode retval =
        cm->openConnection(cm, &paramsMap, NULL, NULL, connectionCallback);
    ck_assert_uint_eq(retval, UA_STATUSCODE_GOOD);

    el->stop(el);
    while(el->state != UA_EVENTLOOPSTATE_STOPPED)
        el->run(el, 1);
    el->free(el);
    el = NULL;
} END_TEST

START_TEST(connectTCP) {
    setupEL();
    el->start(el);

    UA_UInt16 port = 0;
    UA_Boolean listen = true;
    UA_String host = UA_STRING("127.0.0.1");
    UA_Boolean reuseaddr = true;

    UA_KeyValuePair params[4];
    params[0].key = UA_QUALIFIEDNAME(0, "port");
    UA_Variant_setScalar(&params[0].value, &port, &UA_TYPES[UA_TYPES_UINT16]);
    params[1].key = UA_QUALIFIEDNAME(0, "listen");
    UA_Variant_setScalar(&params[1].value, &listen, &UA_TYPES[UA_TYPES_BOOLEAN]);
    params[2].key = UA_QUALIFIEDNAME(0, "address");
    UA_Variant_setScalar(&params[2].value, &host, &UA_TYPES[UA_TYPES_STRING]);
    params[3].key = UA_QUALIFIEDNAME(0, "reuse");
    UA_Variant_setScalar(&params[3].value, &reuseaddr, &UA_TYPES[UA_TYPES_BOOLEAN]);

    UA_KeyValueMap paramsMap;
    paramsMap.map = params;
    paramsMap.mapSize = 4;

    connCount = 0;

    cm->openConnection(cm, &paramsMap, NULL, NULL, connectionCallback);

    size_t listenSockets = connCount;
    port = listenPort;
    ck_assert_uint_ne(port, 0);

#if !defined(UA_ARCHITECTURE_LWIP)
    /* Set up the TCP EventLoop parameters */
    UA_UInt32 maxSockets = (UA_UInt32)(listenSockets + 1); /* Max number of server sockets (default: 0 -> unbounded) */
    UA_KeyValueMap_setScalar(&cm->eventSource.params, UA_QUALIFIEDNAME(0, "max-connections"),
                             (void *)&maxSockets, &UA_TYPES[UA_TYPES_UINT32]);
#endif

    /* Open a client connection */
    clientId = 0;
    listen = false;

    UA_StatusCode retval =
        cm->openConnection(cm, &paramsMap, NULL, (void*)0x01, connectionCallback);
    ck_assert_uint_eq(retval, UA_STATUSCODE_GOOD);
    for(size_t i = 0; i < 2; i++) {
        UA_DateTime next = el->run(el, 1);
        UA_fakeSleep((UA_UInt32)((next - UA_DateTime_now()) / UA_DATETIME_MSEC));
    }
    ck_assert(clientId != 0);

    ck_assert_uint_eq(connCount, listenSockets + 2);

    /* Send a message from the client */
    received = false;
    UA_ByteString snd;
    retval = cm->allocNetworkBuffer(cm, clientId, &snd, strlen(testMsg));
    ck_assert_uint_eq(retval, UA_STATUSCODE_GOOD);
    memcpy(snd.data, testMsg, strlen(testMsg));
    retval = cm->sendWithConnection(cm, clientId, NULL, &snd);
    ck_assert_uint_eq(retval, UA_STATUSCODE_GOOD);
    for(size_t i = 0; i < 2; i++) {
        UA_DateTime next = el->run(el, 1);
        UA_fakeSleep((UA_UInt32)((next - UA_DateTime_now()) / UA_DATETIME_MSEC));
    }
    ck_assert(received);

#if !defined(UA_ARCHITECTURE_LWIP)
    /* Open a second client connection.
     * This should fail because the maximum number of sockets has been reached */
    retval = cm->openConnection(cm, &paramsMap, NULL, (void*)0x01, connectionCallback);
    ck_assert_uint_ne(retval, UA_STATUSCODE_GOOD);
    for(size_t i = 0; i < 2; i++) {
        UA_DateTime next = el->run(el, 1);
        UA_fakeSleep((UA_UInt32)((next - UA_DateTime_now()) / UA_DATETIME_MSEC));
    }
#endif

    /* Close the connection */
    retval = cm->closeConnection(cm, clientId);
    ck_assert_uint_eq(retval, UA_STATUSCODE_GOOD);
    ck_assert_uint_eq(connCount, listenSockets + 2);
    for(size_t i = 0; i < 10; i++) {
        UA_DateTime next = el->run(el, 1);
        UA_fakeSleep((UA_UInt32)((next - UA_DateTime_now()) / UA_DATETIME_MSEC));
    }
    ck_assert_uint_eq(connCount, listenSockets);

    /* Stop the EventLoop */
    int max_stop_iteration_count = 10;
    int iteration = 0;
    el->stop(el);
    while(el->state != UA_EVENTLOOPSTATE_STOPPED &&
          iteration < max_stop_iteration_count) {
        UA_DateTime next = el->run(el, 1);
        UA_fakeSleep((UA_UInt32)((next - UA_DateTime_now()) / UA_DATETIME_MSEC));
        iteration++;
    }
    ck_assert(el->state == UA_EVENTLOOPSTATE_STOPPED);
    el->free(el);
    el = NULL;
} END_TEST

/* The connection manager keeps a static send buffer (defaulting to the
 * recv-bufsize). allocNetworkBuffer reuses it instead of allocating per send,
 * and falls back to a fresh allocation for messages larger than the buffer. */
START_TEST(staticSendBuffer) {
    setupEL();

    /* Configure a small static send buffer */
    UA_UInt32 sendBufSize = 16;
    UA_KeyValueMap_setScalar(&cm->eventSource.params, UA_QUALIFIEDNAME(0, "send-bufsize"),
                             &sendBufSize, &UA_TYPES[UA_TYPES_UINT32]);

    el->start(el);
    /* Run once so the ConnectionManager eventSource starts its static buffers */
    el->run(el, 1);

    /* The resolved rx default was written back into the CM params (so the
     * SecureChannel logic can cap to the static-buffer size); the explicitly
     * configured send-bufsize is untouched. The rx default is
     * architecture-dependent and must match the default passed to
     * UA_EventLoopCommon_allocStaticBuffer in each eventloop porting
     * (64 KiB on POSIX/Win32, 8 KiB on lwip and Zephyr). */
#if defined(UA_ARCHITECTURE_LWIP) || defined(UA_ARCHITECTURE_ZEPHYR)
    UA_UInt32 expectedRxBufSize = 1u << 13;
#else
    UA_UInt32 expectedRxBufSize = 1u << 16;
#endif
    const UA_UInt32 *rxParam = (const UA_UInt32 *)
        UA_KeyValueMap_getScalar(&cm->eventSource.params,
                                 UA_QUALIFIEDNAME(0, "recv-bufsize"),
                                 &UA_TYPES[UA_TYPES_UINT32]);
    ck_assert_ptr_ne(rxParam, NULL);
    ck_assert_uint_eq(*rxParam, expectedRxBufSize);
    const UA_UInt32 *txParam = (const UA_UInt32 *)
        UA_KeyValueMap_getScalar(&cm->eventSource.params,
                                 UA_QUALIFIEDNAME(0, "send-bufsize"),
                                 &UA_TYPES[UA_TYPES_UINT32]);
    ck_assert_ptr_ne(txParam, NULL);
    ck_assert_uint_eq(*txParam, sendBufSize);

    /* A message that fits is served from the static send buffer */
    UA_ByteString a = UA_BYTESTRING_NULL;
    UA_StatusCode retval = cm->allocNetworkBuffer(cm, 0, &a, sendBufSize);
    ck_assert_uint_eq(retval, UA_STATUSCODE_GOOD);
    ck_assert_uint_eq(a.length, sendBufSize);
    UA_Byte *reused = a.data;
    cm->freeNetworkBuffer(cm, 0, &a);

    /* The next fitting allocation reuses the same static buffer (no per-send
     * allocation) */
    UA_ByteString b = UA_BYTESTRING_NULL;
    retval = cm->allocNetworkBuffer(cm, 0, &b, sendBufSize);
    ck_assert_uint_eq(retval, UA_STATUSCODE_GOOD);
    ck_assert_ptr_eq(b.data, reused);
    cm->freeNetworkBuffer(cm, 0, &b);

    /* A message larger than the static buffer falls back to a fresh allocation
     * instead of failing with BadOutOfMemory */
    UA_ByteString big = UA_BYTESTRING_NULL;
    retval = cm->allocNetworkBuffer(cm, 0, &big, sendBufSize * 64);
    ck_assert_uint_eq(retval, UA_STATUSCODE_GOOD);
    ck_assert_uint_eq(big.length, sendBufSize * 64);
    cm->freeNetworkBuffer(cm, 0, &big);

    /* Stop the EventLoop */
    int iteration = 0;
    el->stop(el);
    while(el->state != UA_EVENTLOOPSTATE_STOPPED && iteration < 10) {
        UA_DateTime next = el->run(el, 1);
        UA_fakeSleep((UA_UInt32)((next - UA_DateTime_now()) / UA_DATETIME_MSEC));
        iteration++;
    }
    ck_assert(el->state == UA_EVENTLOOPSTATE_STOPPED);
    el->free(el);
    el = NULL;
} END_TEST

#if defined(UA_ARCHITECTURE_POSIX) && !defined(UA_ARCHITECTURE_LWIP)
typedef struct {
    UA_UInt16 port;
    uintptr_t id;
    UA_Boolean closed;
} ReuseListener;

static void
reuseListenerCallback(UA_ConnectionManager *manager, uintptr_t id, void *application,
                      void **context, UA_ConnectionState state,
                      const UA_KeyValueMap *params, UA_ByteString msg) {
    (void)manager; (void)context; (void)msg;
    ReuseListener *listener = (ReuseListener*)application;
    if(state == UA_CONNECTIONSTATE_CLOSING) {
        listener->closed = true;
        return;
    }
    const UA_UInt16 *port = (const UA_UInt16*)UA_KeyValueMap_getScalar(
        params, UA_QUALIFIEDNAME(0, "listen-port"), &UA_TYPES[UA_TYPES_UINT16]);
    if(port) {
        listener->port = *port;
        listener->id = id;
    }
}

START_TEST(listenTCPReuseRejectsDuplicateAndAllowsRestart) {
    setupEL();
    ck_assert_uint_eq(el->start(el), UA_STATUSCODE_GOOD);
    UA_KeyValueMap params = UA_KEYVALUEMAP_NULL;
    UA_UInt16 port = 0;
    UA_Boolean enabled = true;
    UA_String address = UA_STRING("127.0.0.1");
    UA_KeyValueMap_setScalar(&params, UA_QUALIFIEDNAME(0, "port"), &port, &UA_TYPES[UA_TYPES_UINT16]);
    UA_KeyValueMap_setScalar(&params, UA_QUALIFIEDNAME(0, "address"), &address, &UA_TYPES[UA_TYPES_STRING]);
    UA_KeyValueMap_setScalar(&params, UA_QUALIFIEDNAME(0, "listen"), &enabled, &UA_TYPES[UA_TYPES_BOOLEAN]);
    UA_KeyValueMap_setScalar(&params, UA_QUALIFIEDNAME(0, "reuse"), &enabled, &UA_TYPES[UA_TYPES_BOOLEAN]);
    ReuseListener first = {0}, second = {0};
    ck_assert_uint_eq(cm->openConnection(cm, &params, &first, NULL, reuseListenerCallback), UA_STATUSCODE_GOOD);
    ck_assert_uint_ne(first.port, 0);
    UA_KeyValueMap_setScalar(&params, UA_QUALIFIEDNAME(0, "port"), &first.port, &UA_TYPES[UA_TYPES_UINT16]);
    ck_assert_uint_eq(cm->openConnection(cm, &params, &second, NULL, reuseListenerCallback),
                      UA_STATUSCODE_BADCOMMUNICATIONERROR);
    ck_assert_uint_eq(cm->closeConnection(cm, first.id), UA_STATUSCODE_GOOD);
    while(!first.closed)
        ck_assert_uint_eq(el->run(el, 1), UA_STATUSCODE_GOOD);
    ck_assert(first.closed);
    ck_assert_uint_eq(cm->openConnection(cm, &params, &second, NULL, reuseListenerCallback), UA_STATUSCODE_GOOD);
    UA_KeyValueMap_clear(&params);
    el->stop(el);
    while(el->state != UA_EVENTLOOPSTATE_STOPPED)
        ck_assert_uint_eq(el->run(el, 1), UA_STATUSCODE_GOOD);
    ck_assert_uint_eq(el->state, UA_EVENTLOOPSTATE_STOPPED);
    ck_assert_uint_eq(el->free(el), UA_STATUSCODE_GOOD);
    el = NULL;
} END_TEST

/* With a dynamic port (port 0), sockets are assigned ports by the kernel. These
 * should be equal for IPv4 and IPv6 sockets of the same hostname, otherwise
 * listen-address/listen-port pairs are ambiguous. Different hostnames get their
 * own port. */

#define MAX_DYNAMIC_LISTENERS 8

typedef struct {
    size_t count;
    UA_UInt16 ports[MAX_DYNAMIC_LISTENERS];
    UA_Boolean allInterfaces;
} DynamicListeners;

static void
dynamicListenerCallback(UA_ConnectionManager *manager, uintptr_t id,
                        void *application, void **context,
                        UA_ConnectionState state, const UA_KeyValueMap *params,
                        UA_ByteString msg) {
    (void)manager; (void)id; (void)context; (void)msg;
    if(state != UA_CONNECTIONSTATE_ESTABLISHED)
        return;
    DynamicListeners *listeners = (DynamicListeners*)application;
    const UA_UInt16 *port = (const UA_UInt16*)UA_KeyValueMap_getScalar(
        params, UA_QUALIFIEDNAME(0, "listen-port"), &UA_TYPES[UA_TYPES_UINT16]);
    if(!port || listeners->count >= MAX_DYNAMIC_LISTENERS)
        return;
    listeners->ports[listeners->count++] = *port;

    /* Both families must be reachable as soon as the port is announced. */
    if(listeners->allInterfaces && listeners->count == 1) {
        int fd = connectLoopback(AF_INET, SOCK_STREAM, *port);
        if(fd >= 0)
            ck_assert_int_eq(close(fd), 0);
        fd = connectLoopback(AF_INET6, SOCK_STREAM, *port);
        if(fd >= 0)
            ck_assert_int_eq(close(fd), 0);
    }
}

/* Open listen sockets with port 0. addresses == NULL listens on all
 * interfaces. */
static void
openDynamicListeners(const UA_String *addresses, size_t addressesSize,
                     DynamicListeners *listeners) {
    /* No max-connections limit: every address must get a listen socket */
    el = UA_TEST_EVENTLOOP_NEW(UA_Log_Stdout);
    cm = UA_TEST_TCP_MANAGER_NEW(UA_STRING("tcpCM"));
    el->registerEventSource(el, &cm->eventSource);
    ck_assert_uint_eq(el->start(el), UA_STATUSCODE_GOOD);

    UA_KeyValueMap params = UA_KEYVALUEMAP_NULL;
    UA_UInt16 port = 0;
    UA_Boolean listen = true;
    UA_KeyValueMap_setScalar(&params, UA_QUALIFIEDNAME(0, "port"),
                             &port, &UA_TYPES[UA_TYPES_UINT16]);
    UA_KeyValueMap_setScalar(&params, UA_QUALIFIEDNAME(0, "listen"),
                             &listen, &UA_TYPES[UA_TYPES_BOOLEAN]);
    if(addresses) {
        UA_Variant addressVariant;
        UA_Variant_setArray(&addressVariant, (void*)(uintptr_t)addresses,
                            addressesSize, &UA_TYPES[UA_TYPES_STRING]);
        UA_KeyValueMap_set(&params, UA_QUALIFIEDNAME(0, "address"),
                           &addressVariant);
    }

    memset(listeners, 0, sizeof(*listeners));
    listeners->allInterfaces = (addresses == NULL);
    ck_assert_uint_eq(cm->openConnection(cm, &params, listeners, NULL,
                                         dynamicListenerCallback),
                      UA_STATUSCODE_GOOD);
    UA_KeyValueMap_clear(&params);
    UA_LOG_INFO(UA_Log_Stdout, UA_LOGCATEGORY_APPLICATION,
                "%u listen sockets opened with port 0", (unsigned)listeners->count);
}

static void
closeDynamicListeners(void) {
    el->stop(el);
    for(unsigned i = 0; i < 100 && el->state != UA_EVENTLOOPSTATE_STOPPED; ++i)
        el->run(el, 1);
    ck_assert_uint_eq(el->state, UA_EVENTLOOPSTATE_STOPPED);
    ck_assert_uint_eq(el->free(el), UA_STATUSCODE_GOOD);
    el = NULL;
}

START_TEST(listenTCPDynamicPortAllInterfacesSharesPort) {
    DynamicListeners listeners;
    openDynamicListeners(NULL, 0, &listeners);

    ck_assert_uint_ge(listeners.count, 1);
    ck_assert_uint_ne(listeners.ports[0], 0);
    for(size_t i = 1; i < listeners.count; i++)
        ck_assert_uint_eq(listeners.ports[i], listeners.ports[0]);

    closeDynamicListeners();
} END_TEST

/* Every entry of the address list gets its own port. Use the same address twice:
 * If the port of the first entry was reused, it would be occupied for the second
 * entry and the listen socket would be missing. */
START_TEST(listenTCPDynamicPortAddressListSeparatePorts) {
    UA_String addresses[2] = {UA_STRING_STATIC("127.0.0.1"),
                              UA_STRING_STATIC("127.0.0.1")};
    DynamicListeners listeners;
    openDynamicListeners(addresses, 2, &listeners);

    ck_assert_uint_eq(listeners.count, 2);
    ck_assert_uint_ne(listeners.ports[0], 0);
    ck_assert_uint_ne(listeners.ports[1], 0);
    ck_assert_uint_ne(listeners.ports[0], listeners.ports[1]);

    closeDynamicListeners();
} END_TEST

/* A peer that connects and never reads. The server side of the connection is
 * non-blocking, and a send that cannot go out gives up after the send-timeout
 * instead of blocking the EventLoop forever. */
static uintptr_t stallServerId;
static UA_UInt16 stallPort;

static void
stallCallback(UA_ConnectionManager *manager, uintptr_t id, void *application,
              void **context, UA_ConnectionState state,
              const UA_KeyValueMap *params, UA_ByteString msg) {
    (void)manager; (void)application; (void)context; (void)msg;
    if(state == UA_CONNECTIONSTATE_CLOSING)
        return;
    const UA_UInt16 *port = (const UA_UInt16*)UA_KeyValueMap_getScalar(
        params, UA_QUALIFIEDNAME(0, "listen-port"), &UA_TYPES[UA_TYPES_UINT16]);
    if(port)
        stallPort = *port;
    if(state == UA_CONNECTIONSTATE_ESTABLISHED &&
       UA_KeyValueMap_get(params, UA_QUALIFIEDNAME(0, "remote-address")))
        stallServerId = id;
}

/* Start the EventLoop with the limits for blocked sends and listen on a free
 * port */
static void
stallListen(UA_UInt32 timeout, UA_UInt32 totalTimeout) {
    setupEL();
    UA_KeyValueMap_setScalar(&cm->eventSource.params, UA_QUALIFIEDNAME(0, "send-timeout"),
                             &timeout, &UA_TYPES[UA_TYPES_UINT32]);
    UA_KeyValueMap_setScalar(&cm->eventSource.params, UA_QUALIFIEDNAME(0, "send-total-timeout"),
                             &totalTimeout, &UA_TYPES[UA_TYPES_UINT32]);
    UA_UInt32 maxSockets = 8;
    UA_KeyValueMap_setScalar(&cm->eventSource.params, UA_QUALIFIEDNAME(0, "max-connections"),
                             &maxSockets, &UA_TYPES[UA_TYPES_UINT32]);
    ck_assert_uint_eq(el->start(el), UA_STATUSCODE_GOOD);

    UA_KeyValueMap params = UA_KEYVALUEMAP_NULL;
    UA_UInt16 port = 0;
    UA_Boolean listen = true;
    UA_String address = UA_STRING("127.0.0.1");
    UA_KeyValueMap_setScalar(&params, UA_QUALIFIEDNAME(0, "port"), &port, &UA_TYPES[UA_TYPES_UINT16]);
    UA_KeyValueMap_setScalar(&params, UA_QUALIFIEDNAME(0, "address"), &address, &UA_TYPES[UA_TYPES_STRING]);
    UA_KeyValueMap_setScalar(&params, UA_QUALIFIEDNAME(0, "listen"), &listen, &UA_TYPES[UA_TYPES_BOOLEAN]);
    stallPort = 0;
    ck_assert_uint_eq(cm->openConnection(cm, &params, NULL, NULL, stallCallback),
                      UA_STATUSCODE_GOOD);
    UA_KeyValueMap_clear(&params);
    ck_assert_uint_ne(stallPort, 0);
}

/* Connect a peer with a 4 kB receive buffer. Returns the peer's socket; the
 * server side of the connection is stallServerId. */
static int
stallPeer(void) {
    stallServerId = 0;
    int peer = socket(AF_INET, SOCK_STREAM, 0);
    ck_assert_int_ge(peer, 0);
    int rcvbuf = 4096;
    setsockopt(peer, SOL_SOCKET, SO_RCVBUF, (const char*)&rcvbuf, sizeof(rcvbuf));
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_port = htons(stallPort);
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    ck_assert_int_eq(connect(peer, (struct sockaddr*)&sa, sizeof(sa)), 0);
    for(unsigned i = 0; i < 100 && stallServerId == 0; i++)
        el->run(el, 10);
    ck_assert_uint_ne(stallServerId, 0);
    return peer;
}

/* The socket at the server side of the connection: the one connected to the
 * address of the peer. The connection ID does not tell it. */
static int
stallServerSocket(int peer) {
    struct sockaddr_in local, remote;
    socklen_t len = sizeof(local);
    ck_assert_int_eq(getsockname(peer, (struct sockaddr*)&local, &len), 0);
    for(int fd = 0; fd < 1024; fd++) {
        len = sizeof(remote);
        if(getpeername(fd, (struct sockaddr*)&remote, &len) == 0 &&
           remote.sin_family == AF_INET && remote.sin_port == local.sin_port)
            return fd;
    }
    ck_abort_msg("No socket for the server side of the connection");
    return -1;
}

/* Send until a send fails. Returns how long that took: filling the buffers
 * takes next to no time, the rest is waiting. */
static UA_DateTime
stallSend(uintptr_t id) {
    UA_StatusCode res = UA_STATUSCODE_GOOD;
    UA_DateTime t0 = UA_DateTime_nowMonotonic();
    for(unsigned i = 0; i < 1000 && res == UA_STATUSCODE_GOOD; i++) {
        UA_ByteString buf;
        ck_assert_uint_eq(cm->allocNetworkBuffer(cm, id, &buf, 1u << 16), UA_STATUSCODE_GOOD);
        memset(buf.data, 'x', buf.length);
        res = cm->sendWithConnection(cm, id, NULL, &buf);
    }
    ck_assert_uint_eq(res, UA_STATUSCODE_BADCONNECTIONCLOSED);
    return UA_DateTime_nowMonotonic() - t0;
}

static void
stallTeardown(int peer) {
    close(peer);
    el->stop(el);
    for(unsigned i = 0; i < 100 && el->state != UA_EVENTLOOPSTATE_STOPPED; ++i)
        el->run(el, 1);
    ck_assert_uint_eq(el->state, UA_EVENTLOOPSTATE_STOPPED);
    ck_assert_uint_eq(el->free(el), UA_STATUSCODE_GOOD);
    el = NULL;
}

START_TEST(sendTimeoutToPeerThatDoesNotRead) {
    /* The peer never calls recv */
    stallListen(300, 0);
    int peer = stallPeer();

    /* Accepted sockets are non-blocking: Linux does not pass O_NONBLOCK on
     * from the listen socket */
    int fl = fcntl(stallServerSocket(peer), F_GETFL, 0);
    ck_assert(fl >= 0 && (fl & O_NONBLOCK) != 0);

    /* Fill the peer's window until a send gives up */
    UA_DateTime failedAfter = stallSend(stallServerId);
    ck_assert_int_ge(failedAfter, 250 * UA_DATETIME_MSEC);
    ck_assert_int_lt(failedAfter, 5 * UA_DATETIME_SEC);
    stallTeardown(peer);
} END_TEST

/* A slow peer that keeps reading: the send-timeout bounds a send without
 * progress, not a send that takes long. The peer pauses 150 ms between
 * bursts of 1 MB, so a 12 MB send stalls again and again, each time for less
 * than the 500 ms timeout, and takes well over twice the timeout in all
 * (whatever the socket buffers hold). */
#define SLOW_BURST (1u << 20)
#define SLOW_TOTAL (12u << 20)

typedef struct {
    int fd;
    size_t got;
} SlowReader;

static void *
slowReader(void *arg) {
    SlowReader *r = (SlowReader*)arg;
    static char chunk[1u << 16];
    while(true) {
        usleep(150 * 1000);
        size_t burst = 0;
        while(burst < SLOW_BURST) {
            if(r->got >= SLOW_TOTAL)
                return NULL;
            ssize_t n = recv(r->fd, chunk, sizeof(chunk), 0);
            if(n <= 0)
                return NULL;
            burst += (size_t)n;
            r->got += (size_t)n;
        }
    }
}

START_TEST(sendTimeoutKeepsSlowPeer) {
    stallListen(500, 0);
    int peer = stallPeer();
    UA_ByteString buf;
    ck_assert_uint_eq(cm->allocNetworkBuffer(cm, stallServerId, &buf, SLOW_TOTAL),
                      UA_STATUSCODE_GOOD);
    memset(buf.data, 'x', buf.length);
    SlowReader r = {peer, 0};
    pthread_t reader;
    ck_assert_int_eq(pthread_create(&reader, NULL, slowReader, &r), 0);

    UA_DateTime t0 = UA_DateTime_nowMonotonic();
    UA_StatusCode res = cm->sendWithConnection(cm, stallServerId, NULL, &buf);
    UA_DateTime took = UA_DateTime_nowMonotonic() - t0;
    pthread_join(reader, NULL);
    ck_assert_uint_eq(res, UA_STATUSCODE_GOOD);
    ck_assert_uint_eq(r.got, SLOW_TOTAL);
    ck_assert_int_ge(took, 1000 * UA_DATETIME_MSEC);
    stallTeardown(peer);
} END_TEST

/* The same peer with a limit for the sends of one iteration: the progress it
 * makes does not help */
START_TEST(sendTotalTimeoutClosesSlowPeer) {
    stallListen(5000, 600);
    int peer = stallPeer();
    UA_ByteString buf;
    ck_assert_uint_eq(cm->allocNetworkBuffer(cm, stallServerId, &buf, SLOW_TOTAL),
                      UA_STATUSCODE_GOOD);
    memset(buf.data, 'x', buf.length);
    SlowReader r = {peer, 0};
    pthread_t reader;
    ck_assert_int_eq(pthread_create(&reader, NULL, slowReader, &r), 0);

    UA_DateTime t0 = UA_DateTime_nowMonotonic();
    UA_StatusCode res = cm->sendWithConnection(cm, stallServerId, NULL, &buf);
    UA_DateTime took = UA_DateTime_nowMonotonic() - t0;
    ck_assert_uint_eq(res, UA_STATUSCODE_BADCONNECTIONCLOSED);
    ck_assert_int_ge(took, 550 * UA_DATETIME_MSEC);
    ck_assert_int_lt(took, 4 * UA_DATETIME_SEC); /* not the send-timeout */
    shutdown(peer, SHUT_RDWR);
    pthread_join(reader, NULL);
    stallTeardown(peer);
} END_TEST

/* The first peer uses up the limit of the iteration. The next one may still
 * wait for a poll interval. The next iteration has the full limit again. */
START_TEST(sendTotalTimeoutPerIteration) {
    stallListen(5000, 1000);
    int peers[3];
    uintptr_t ids[3];
    for(size_t i = 0; i < 3; i++) {
        peers[i] = stallPeer();
        ids[i] = stallServerId;
    }
    UA_DateTime first = stallSend(ids[0]);
    UA_DateTime second = stallSend(ids[1]);
    ck_assert_uint_eq(el->run(el, 1), UA_STATUSCODE_GOOD);
    UA_DateTime third = stallSend(ids[2]);
    ck_assert_int_ge(first, 900 * UA_DATETIME_MSEC);
    ck_assert_int_ge(second, 90 * UA_DATETIME_MSEC);
    ck_assert_int_lt(second, 800 * UA_DATETIME_MSEC);
    ck_assert_int_ge(third, 900 * UA_DATETIME_MSEC);
    ck_assert_int_lt(third, 4 * UA_DATETIME_SEC); /* not the send-timeout */
    close(peers[0]);
    close(peers[1]);
    stallTeardown(peers[2]);
} END_TEST

#ifdef __linux__
/* A peer that reads 100 kB/s without a pause. Linux reports the socket as
 * writable when a third of the send buffer is free, here after more than a
 * second. The send must notice the progress before that. */
#define STEADY_TOTAL (700u * 1000u)

static void *
steadyReader(void *arg) {
    SlowReader *r = (SlowReader*)arg;
    char chunk[1000];
    while(r->got < STEADY_TOTAL) {
        usleep(10 * 1000);
        ssize_t n = recv(r->fd, chunk, sizeof(chunk), 0);
        if(n <= 0)
            break;
        r->got += (size_t)n;
    }
    return NULL;
}

START_TEST(sendTimeoutKeepsSteadyPeer) {
    stallListen(500, 0);
    int peer = stallPeer();
    int sndbuf = 200 * 1000; /* Linux doubles it */
    ck_assert_int_eq(setsockopt(stallServerSocket(peer), SOL_SOCKET, SO_SNDBUF,
                                &sndbuf, sizeof(sndbuf)), 0);
    UA_ByteString buf;
    ck_assert_uint_eq(cm->allocNetworkBuffer(cm, stallServerId, &buf, STEADY_TOTAL),
                      UA_STATUSCODE_GOOD);
    memset(buf.data, 'x', buf.length);
    SlowReader r = {peer, 0};
    pthread_t reader;
    ck_assert_int_eq(pthread_create(&reader, NULL, steadyReader, &r), 0);
    UA_StatusCode res = cm->sendWithConnection(cm, stallServerId, NULL, &buf);
    if(res != UA_STATUSCODE_GOOD)
        shutdown(peer, SHUT_RDWR);
    pthread_join(reader, NULL);
    ck_assert_uint_eq(res, UA_STATUSCODE_GOOD);
    ck_assert_uint_eq(r.got, STEADY_TOTAL);
    stallTeardown(peer);
} END_TEST
#endif
#endif

int main(void) {
    Suite *s  = suite_create("Test TCP EventLoop");
    TCase *tc = tcase_create("test cases");
#if defined(UA_ARCHITECTURE_POSIX) && !defined(UA_ARCHITECTURE_LWIP)
    tcase_add_test(tc, listenTCPReuseRejectsDuplicateAndAllowsRestart);
    tcase_add_test(tc, listenTCPDynamicPortAllInterfacesSharesPort);
    tcase_add_test(tc, listenTCPDynamicPortAddressListSeparatePorts);
    tcase_add_test(tc, sendTimeoutToPeerThatDoesNotRead);
    tcase_add_test(tc, sendTimeoutKeepsSlowPeer);
    tcase_add_test(tc, sendTotalTimeoutClosesSlowPeer);
    tcase_add_test(tc, sendTotalTimeoutPerIteration);
#ifdef __linux__
    tcase_add_test(tc, sendTimeoutKeepsSteadyPeer);
#endif
#endif
    tcase_add_test(tc, listenTCP);
    tcase_add_test(tc, listenTCPAddressArrayUsesPerElementLength);
    tcase_add_test(tc, connectTCP);
    tcase_add_test(tc, staticSendBuffer);
    suite_add_tcase(s, tc);

    SRunner *sr = srunner_create(s);
    srunner_set_fork_status(sr, CK_NOFORK);
    srunner_run_all (sr, CK_NORMAL);
    int number_failed = srunner_ntests_failed(sr);
    srunner_free(sr);

    return (number_failed == 0) ? EXIT_SUCCESS : EXIT_FAILURE;
}
