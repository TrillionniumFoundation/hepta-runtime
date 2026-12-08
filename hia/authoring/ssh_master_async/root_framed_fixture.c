/* Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0 */
/* Private frame/trace observer only. Directory policy and all owned effects
 * execute in the separately linked HIA plus assembly continuation object. */
#define _GNU_SOURCE
#include "root.h"
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
extern void ssh_root_hia(void);
static struct hia_root_continuation state;
static int journal = -1;

static void all_write(int fd, const void *data, size_t size) {
    const unsigned char *p = data;
    while (size) {
        ssize_t n = write(fd, p, size);
        if (n < 0 && errno == EINTR) continue;
        assert(n > 0); p += n; size -= (size_t)n;
    }
}
static int all_read(void *data, size_t size, int allow_eof) {
    unsigned char *p = data;
    size_t at = 0;
    while (at < size) {
        ssize_t n = read(STDIN_FILENO, p + at, size - at);
        if (n < 0 && errno == EINTR) continue;
        if (!n && allow_eof && !at) return 0;
        assert(n > 0); at += (size_t)n;
    }
    return 1;
}
static void observed(void *opaque, const void *record, size_t size) {
    (void)opaque;
    assert(journal >= 0 && size <= 33408);
    uint64_t extent = size;
    all_write(journal, &extent, sizeof(extent));
    all_write(journal, record, size);
}
int main(int argc, char **argv) {
    (void)argv; assert(argc == 1);
    const char *directory = getenv("HIA_ROOT_CONTINUATION_JOURNALS");
    assert(directory && directory[0] == '/');
    char path[4096];
    int n = snprintf(path, sizeof(path), "%s/%ld.bin", directory, (long)getpid());
    assert(n > 0 && (size_t)n < sizeof(path));
    journal = open(path, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
    assert(journal >= 0);
    const struct hia_root_observer observer = {observed, NULL};
    unsigned char request[4224];
    uint64_t extent;
    int started = 0;
    while (all_read(&extent, 8, 1)) {
        assert(extent >= 128 && extent <= sizeof(request));
        assert(all_read(request, (size_t)extent, 0));
        intptr_t status = started
            ? ssh_root_async_advance(&state, sizeof(state), request, (size_t)extent)
            : ssh_root_async_start(&state, sizeof(state), (void *)ssh_root_hia,
                                   request, (size_t)extent, &observer);
        started = 1;
        while (status == 2) status = ssh_root_async_step(&state, sizeof(state));
        assert(status == 0);
        struct hia_root_view view;
        assert(ssh_root_async_view(&state, sizeof(state), &view, sizeof(view)) == 0);
        assert(view.result >= 128 && view.result <= sizeof(view.output));
        all_write(STDOUT_FILENO, &view.result, 8);
        all_write(STDOUT_FILENO, view.output, (size_t)view.result);
    }
    assert(close(journal) == 0);
    return 0;
}
