# This module tries to find libWebsockets library and include files
#
# LIBWEBSOCKETS_INCLUDE_DIR, path where to find libwebsockets.h
# LIBWEBSOCKETS_LIBRARY_DIR, path where to find libwebsockets.so
# LIBWEBSOCKETS_LIBRARIES, the library to link against
# LIBWEBSOCKETS_FOUND, If false, do not try to use libWebSockets
#
# This currently works probably only for Linux

include(FindPackageHandleStandardArgs)
SET ( LIBWEBSOCKETS_FOUND FALSE )

FIND_PATH ( LIBWEBSOCKETS_INCLUDE_DIR NAMES libwebsockets.h
            HINTS /usr/local/include /usr/include
)

FIND_LIBRARY ( LIBWEBSOCKETS_LIBRARIES NAMES websockets
               HINTS /usr/local/lib /usr/lib
)

GET_FILENAME_COMPONENT( LIBWEBSOCKETS_LIBRARY_DIR ${LIBWEBSOCKETS_LIBRARIES} PATH )

# On Apple, the async DNS resolver of libwebsockets 5.1 and newer reads the
# system resolver configuration through SystemConfiguration and CoreFoundation.
# A static library cannot carry these dependencies, so add them here.
IF ( APPLE AND LIBWEBSOCKETS_LIBRARIES MATCHES "\\.a$"
     AND EXISTS "${LIBWEBSOCKETS_INCLUDE_DIR}/lws_config.h" )
    FILE ( STRINGS "${LIBWEBSOCKETS_INCLUDE_DIR}/lws_config.h" _LWS_ASYNC_DNS
           REGEX "^#define LWS_WITH_SYS_ASYNC_DNS$" )
    IF ( _LWS_ASYNC_DNS )
        SET ( LIBWEBSOCKETS_LIBRARIES ${LIBWEBSOCKETS_LIBRARIES}
              "-framework CoreFoundation" "-framework SystemConfiguration" )
    ENDIF ( )
    UNSET ( _LWS_ASYNC_DNS )
ENDIF ( )

IF ( LIBWEBSOCKETS_INCLUDE_DIR )
    IF ( LIBWEBSOCKETS_LIBRARIES )
        SET ( LIBWEBSOCKETS_FOUND TRUE )
    ENDIF ( LIBWEBSOCKETS_LIBRARIES )
ENDIF ( LIBWEBSOCKETS_INCLUDE_DIR )


IF ( LIBWEBSOCKETS_FOUND )
    MARK_AS_ADVANCED(
            LIBWEBSOCKETS_LIBRARY_DIR
            LIBWEBSOCKETS_INCLUDE_DIR
            LIBWEBSOCKETS_LIBRARIES
    )
ENDIF ( )

find_package_handle_standard_args(libwebsockets
                                  DEFAULT_MSG
                                  LIBWEBSOCKETS_INCLUDE_DIR
                                  LIBWEBSOCKETS_LIBRARIES)
