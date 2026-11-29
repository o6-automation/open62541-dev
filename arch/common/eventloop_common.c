/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/.
 *
 *    Copyright 2022 (c) Fraunhofer IOSB (Author: Julius Pfrommer)
 *    Copyright 2026 (c) o6 Automation GmbH (Author: Julius Pfrommer)
 */

#include "eventloop_common.h"

#if defined(UA_ARCHITECTURE_LWIP)
#include "../lwip/eventloop_lwip.h"
#elif defined(UA_ARCHITECTURE_ZEPHYR)
#include "../zephyr/eventloop_zephyr.h"
#elif defined(UA_ARCHITECTURE_WIN32)
#include "../win32/eventloop_iocp.h"
#elif defined(UA_ARCHITECTURE_POSIX)
#include "../posix/eventloop_posix.h"
#endif

UA_StatusCode
UA_EventLoopCommon_allocStaticBuffer(UA_KeyValueMap *params,
                                     UA_QualifiedName name,
                                     UA_UInt32 defaultSize,
                                     UA_ByteString *buf) {
    UA_StatusCode res = UA_STATUSCODE_GOOD;
    UA_UInt32 bufSize = defaultSize;
    const UA_UInt32 *configBufSize = (const UA_UInt32 *)
        UA_KeyValueMap_getScalar(params, name, &UA_TYPES[UA_TYPES_UINT32]);
    if(configBufSize)
        bufSize = *configBufSize;
    else
        /* Write the resolved default back into the params so the
         * SecureChannel constraint logic in ua_transport_tcp.c caps the
         * channel to the actual static-buffer size. */
        res = UA_KeyValueMap_setScalar(params, name, &bufSize,
                                       &UA_TYPES[UA_TYPES_UINT32]);
    if(buf->length != bufSize) {
        UA_ByteString_clear(buf);
        res |= UA_ByteString_allocBuffer(buf, bufSize);
    }
    return res;
}

/* Numeric formatting only: logging must never perform another DNS lookup. */
void
UA_TCP_logAddress(const UA_Logger *logger, uintptr_t id, UA_LogLevel level,
                  const char *action, const struct sockaddr *address,
                  size_t addressLength, uintptr_t socket, int error) {
    char host[64] = "?", port[6] = "?";
    if(address) {
#ifdef UA_ARCHITECTURE_WIN32
        getnameinfo(address, (int)addressLength, host, sizeof(host),
                    port, sizeof(port), NI_NUMERICHOST | NI_NUMERICSERV);
#else
        UA_getnameinfo(address, (socklen_t)addressLength, host, sizeof(host),
                       port, sizeof(port), NI_NUMERICHOST | NI_NUMERICSERV);
#endif
    }
    const char *left = (address && address->sa_family == AF_INET6) ? "[" : "";
    const char *right = (address && address->sa_family == AF_INET6) ? "]" : "";
    if(error) {
#ifdef UA_ARCHITECTURE_WIN32
        char description[256] = "Socket error";
        FormatMessageA(FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS,
                       NULL, (DWORD)error, 0, description, sizeof(description), NULL);
        description[strcspn(description, "\r\n")] = 0;
#else
        const char *description = strerror(error);
#endif
        UA_LOG_DEBUG(logger, UA_LOGCATEGORY_NETWORK,
                     "TCP %" PRIuPTR " | %s%s%s:%s failed: %s (%d)",
                     id, left, host, right, port, description, error);
    } else if(level == UA_LOGLEVEL_DEBUG) {
        UA_LOG_DEBUG(logger, UA_LOGCATEGORY_NETWORK,
                     "TCP %" PRIuPTR " | %s %s%s%s:%s (socket=%" PRIuPTR ")",
                     id, action, left, host, right, port, socket);
    } else {
        UA_LOG_INFO(logger, UA_LOGCATEGORY_NETWORK,
                    "TCP %" PRIuPTR " | %s %s%s%s:%s",
                    id, action, left, host, right, port);
    }
}
