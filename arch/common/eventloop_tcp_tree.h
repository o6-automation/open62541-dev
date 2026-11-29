/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

/* TCP connection IDs are record addresses, independent of the current socket.
 * Reuse UA_RegisteredFD's tree links and the manager's existing tree. The
 * EventLoop registers OS descriptors separately and does not search this tree.
 * Include after the architecture's UA_RegisteredFD and UA_FDTree definitions. */

static enum ZIP_CMP
TCP_compareConnection(const void *a, const void *b) {
    return ((uintptr_t)a == (uintptr_t)b) ? ZIP_CMP_EQ :
        (((uintptr_t)a < (uintptr_t)b) ? ZIP_CMP_LESS : ZIP_CMP_MORE);
}

static void
TCP_insertConnection(UA_FDTree *tree, UA_RegisteredFD *rfd) {
    /* Key offset zero makes the record address itself the key. */
    __ZIP_INSERT(tree, TCP_compareConnection,
                 offsetof(UA_RegisteredFD, zipPointers), 0, rfd);
}

static void
TCP_removeConnection(UA_FDTree *tree, UA_RegisteredFD *rfd) {
    __ZIP_REMOVE(tree, TCP_compareConnection,
                 offsetof(UA_RegisteredFD, zipPointers), 0, rfd);
}

static UA_RegisteredFD *
TCP_findConnection(UA_FDTree *tree, uintptr_t id) {
    UA_RegisteredFD *rfd = ZIP_ROOT(tree);
    while(rfd) {
        uintptr_t current = (uintptr_t)rfd;
        if(current == id)
            return rfd;
        rfd = (id < current) ? rfd->zipPointers.left : rfd->zipPointers.right;
    }
    return NULL;
}
