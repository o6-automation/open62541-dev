/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/.
 *
 *    Copyright 2021 (c) Fraunhofer IOSB (Author: Julius Pfrommer)
 *    Copyright 2021 (c) Fraunhofer IOSB (Author: Jan Hermes)
 */

#ifndef UA_EVENTLOOP_COMMON_H_
#define UA_EVENTLOOP_COMMON_H_

#include <open62541/plugin/eventloop.h>
#include <inttypes.h>

#if defined(UA_ARCHITECTURE_LWIP)
# include <lwip/sockets.h>
#elif defined(UA_ARCHITECTURE_ZEPHYR)
# include <zephyr/net/socket.h>
#elif defined(UA_ARCHITECTURE_WIN32)
# include <winsock2.h>
#else
# include <sys/socket.h>
#endif

/* Utility definitions to be used in EventLoop implementations.
 * Not part of the public API. */

_UA_BEGIN_DECLS

/* (Re)allocate a static network buffer sized by the UInt32 parameter `name`.
 * If the parameter is not set, use defaultSize and write it back into the
 * params so that readers of the params (e.g. the SecureChannel constraint
 * logic in ua_transport_tcp.c) see the size that was actually allocated. */
UA_StatusCode
UA_EventLoopCommon_allocStaticBuffer(UA_KeyValueMap *params,
                                     UA_QualifiedName name,
                                     UA_UInt32 defaultSize,
                                     UA_ByteString *buf);

/* Log a numeric TCP address without performing a DNS lookup. */
void
UA_TCP_logAddress(const UA_Logger *logger, uintptr_t id, UA_LogLevel level,
                  const char *action, const struct sockaddr *address,
                  size_t addressLength, uintptr_t socket, int error);

_UA_END_DECLS

#endif /* UA_EVENTLOOP_COMMON_H_ */
