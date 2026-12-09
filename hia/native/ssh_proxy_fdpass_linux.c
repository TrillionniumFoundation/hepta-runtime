// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
// Linux x86-64 syscall capsule for the HIA typed SSH proxy policy.
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <net/if.h>
#include <netinet/in.h>
#include <poll.h>
#include <signal.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

enum {
    HEADER = 32, ROW = 136, PLAN_MAX = HEADER + 16 * ROW,
    BANNER_HEADER = 16, BANNER_MAX = 8192,
    INVENTORY_HEADER = 96, INVENTORY_MAX = 256 * 1024, INVENTORY_WORK = 13 * 1024 * 1024,
    PLAN = 0, START = 1, ATTEMPT = 2, REMAINING = 3, BANNER = 4,
    EXPIRED = 1, NEED_MORE = 2, PEER_CLOSED = 3,
    EXPIRED_BEFORE_POLL = -2,
    HAS_SOURCE = 1, REQUIRE_INTERFACE = 2, CHECK_BANNER = 4,
    TARGET_SCOPE = 8, SOURCE_SCOPE = 16,
    DIAG_HEADER = 128, DIAG_WORK = 2 * 1024 * 1024,
    DIAG_SHOW = 0, DIAG_REPORT = 1, DIAG_ERROR = 2, DIAG_STDOUT_FLUSH = 4,
    OUTPUT_FAILURE = 120, FLUSH_ERROR_MAX = 128, FLUSH_OS = 0, FLUSH_PIPE, FLUSH_BLOCKING,
    ERROR_TEXT = 0, ERROR_DUPLICATE, ERROR_ERRNO, ERROR_PATH,
    ERROR_REGULAR, ERROR_OWNER, ERROR_SIZE, ERROR_CHANGED, ERROR_PEER, ERROR_PORT, ERROR_CONFIG,
    ERROR_INTEGER_RESOURCE,
    DIAG_PAYLOAD_MAX = INVENTORY_MAX + 1024, PORT_OUT_OF_RANGE = 65536,
    MODE_FDPASS = 0, MODE_SHOW = 1, MODE_PROBE = 2,
    CLI_HEADER = 40, CLI_ROW = 16, CLI_REPLY = 64, CLI_SCRATCH_PREFIX = 24576,
    STDOUT_PRESENT = 1, STDERR_PRESENT = 2,
    ERR_GENERIC = 0, ERR_CLOSED, ERR_BAD_BANNER, ERR_BANNER_LIMIT,
    ERR_TIMEOUT, ERR_BANNER_TIMEOUT,
};

static unsigned int standard_streams;

// The exact flat HIA image is linked in an RX section as one SysV ABI entry.
extern uint64_t hepta_ssh_proxy_policy(const void *, uint64_t, void *, uint64_t, void *, uint64_t);
extern uint64_t hepta_ssh_proxy_inventory(const void *, uint64_t, void *, uint64_t, void *, uint64_t);
extern uint64_t hepta_ssh_proxy_diagnostics(const void *, uint64_t, void *, uint64_t, void *, uint64_t);

struct observed_address {
    uint64_t port, flow, scope, size;
    char text[64];
};

struct observation {
    uint64_t elapsed, connected, interface_bound, error, kind, warning, reserved, banner_size;
    unsigned char banner[256];
    struct observed_address local, remote;
    char error_text[128], warning_text[128];
};

_Static_assert(sizeof(struct observed_address) == 96, "diagnostics address ABI");
_Static_assert(sizeof(struct observation) == 768, "diagnostics row ABI");
_Static_assert(offsetof(struct observation, local) == 320 && offsetof(struct observation, remote) == 416,
               "diagnostics socket observation ABI");

static uint64_t word(const unsigned char *raw)
{
    uint64_t value;
    memcpy(&value, raw, sizeof(value));
    return value;
}

static void put(unsigned char *raw, uint64_t value)
{
    memcpy(raw, &value, sizeof(value));
}

static double seconds(uint64_t bits)
{
    double value;
    memcpy(&value, &bits, sizeof(value));
    return value;
}

static void request(unsigned char *raw, uint64_t operation)
{
    memcpy(raw, "HSPPRQ01", 8);
    put(raw + 8, operation);
}

static ssize_t policy(const void *input, size_t size, unsigned char *output, size_t capacity)
{
    // This HIA component has no state or workspace.
    uint64_t produced = hepta_ssh_proxy_policy(input, size, output, capacity, NULL, 0);
    if (produced < HEADER || produced > capacity || memcmp(output, "HSPPRP01", 8) != 0) {
        errno = EPROTO;
        return -1;
    }
    return (ssize_t)produced;
}

static ssize_t read_input(const char *path, unsigned char *input, size_t limit, int *failure)
{
    int descriptor;
    do {
        descriptor = open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    } while (descriptor < 0 && errno == EINTR);
    if (descriptor < 0) {
        *failure = ERROR_PATH;
        return -1;
    }
    *failure = ERROR_ERRNO;
    struct stat before, after;
    int saved_errno;
    ssize_t used = -1;
    if (fstat(descriptor, &before) < 0)
        goto done;
    if (!S_ISREG(before.st_mode)) {
        *failure = ERROR_REGULAR;
        goto done;
    }
    if ((before.st_uid != 0 && before.st_uid != geteuid()) || (before.st_mode & 022)) {
        *failure = ERROR_OWNER;
        goto done;
    }
    if (before.st_size < 0 || (uint64_t)before.st_size > limit) {
        *failure = ERROR_SIZE;
        goto done;
    }
    size_t at = 0;
    while (at <= limit) {
        ssize_t got = read(descriptor, input + at, limit + 1 - at);
        if (got == 0)
            break;
        if (got < 0) {
            if (errno == EINTR)
                continue;
            goto done;
        }
        at += (size_t)got;
    }
    if (at > limit) {
        *failure = ERROR_SIZE;
        goto done;
    }
    if (fstat(descriptor, &after) < 0)
        goto done;
    if (at != (size_t)before.st_size || before.st_size != after.st_size
        || before.st_mode != after.st_mode || before.st_uid != after.st_uid
        || before.st_mtim.tv_sec != after.st_mtim.tv_sec
        || before.st_mtim.tv_nsec != after.st_mtim.tv_nsec
        || before.st_ctim.tv_sec != after.st_ctim.tv_sec
        || before.st_ctim.tv_nsec != after.st_ctim.tv_nsec) {
        *failure = ERROR_CHANGED;
        goto done;
    }
    used = (ssize_t)at;
done:
    // Closing the read-only fd must not replace the admission diagnostic.
    saved_errno = errno;
    close(descriptor);
    errno = saved_errno;
    return used;
}

struct inventory_options {
    const char *path;
    const char *peer;
    uint64_t port;
    int mode, verbose;
};

static unsigned char inventory_workspace[INVENTORY_WORK];

static void inventory_header(unsigned char *input, uint64_t operation, uint64_t port, const char *peer)
{
    size_t size = peer ? strlen(peer) : 0;
    memset(input, 0, INVENTORY_HEADER);
    memcpy(input, "HSINVR01", 8);
    put(input + 8, operation);
    put(input + 16, port);
    put(input + 24, size);
    if (size <= 64 && size)
        memcpy(input + 32, peer, size);
}

static int inventory_peer(const char *peer, uint64_t *valid)
{
    unsigned char input[INVENTORY_HEADER], reply[16];
    inventory_header(input, 4, UINT64_MAX, peer);
    uint64_t produced = hepta_ssh_proxy_inventory(input, sizeof(input),
        reply, sizeof(reply), inventory_workspace, sizeof(inventory_workspace));
    if (produced != sizeof(reply) || memcmp(reply, "HSINVA01", 8) != 0)
        return -1;
    *valid = word(reply + 8);
    return 0;
}

static size_t pack_cli_item(unsigned char *input, size_t row, size_t pos, const char *value)
{
    if (!value)
        value = "";
    size_t n = strlen(value);
    put(input + row, pos);
    put(input + row + 8, n);
    memcpy(input + pos, value, n + 1);
    return pos + n + 1;
}

static unsigned char *pack_argv(int argc, char **argv, size_t *size, size_t *payload)
{
    // Forward raw environment strings and terminal observations to HIA.
    const char *settings[] = {
        getenv("COLUMNS"), getenv("PYTHON_COLORS"), getenv("NO_COLOR"),
        getenv("FORCE_COLOR"), getenv("TERM"),
    };
    const size_t count = sizeof(settings) / sizeof(settings[0]);
    *payload = CLI_HEADER + (count + (size_t)argc) * CLI_ROW;
    *size = *payload;
    for (size_t i = 0; i < count; ++i)
        *size += (settings[i] ? strlen(settings[i]) : 0) + 1;
    for (int i = 0; i < argc; ++i)
        *size += strlen(argv[i]) + 1;
    // Linux exec has a much smaller aggregate limit. Also keep the maximum
    // native reply (six bytes per raw byte plus fixed text) in the u32 ABI.
    if (*size - *payload > (UINT32_MAX - 4096u) / 6)
        return NULL;
    unsigned char *input = malloc(*size);
    if (!input)
        return NULL;
    struct winsize geometry = {0};
    int columns = ioctl(STDOUT_FILENO, TIOCGWINSZ, &geometry) == 0 ? geometry.ws_col : 0;
    memcpy(input, "HSPCLQ03", 8);
    put(input + 8, (uint64_t)argc);
    put(input + 16, (uint64_t)columns);
    put(input + 24, isatty(STDOUT_FILENO) == 1);
    put(input + 32, standard_streams);
    size_t pos = *payload;
    for (size_t i = 0; i < count; ++i)
        pos = pack_cli_item(input, CLI_HEADER + i * CLI_ROW, pos, settings[i]);
    for (int i = 0; i < argc; ++i)
        pos = pack_cli_item(input, CLI_HEADER + (count + (size_t)i) * CLI_ROW, pos, argv[i]);
    return input;
}

static int flush_bytes(FILE *stream, const void *bytes, size_t size)
{
    if (!stream)
        return 0;
    unsigned int destination = stream == stdout ? STDOUT_PRESENT : STDERR_PRESENT;
    if (!(standard_streams & destination)) {
        // A later open/socket can reuse a descriptor absent at startup.
        errno = EBADF;
        return -1;
    }
    return fwrite(bytes, 1, size, stream) == size && fflush(stream) == 0 ? 0 : -1;
}

static FILE *inspection_output(void)
{
    return standard_streams & STDOUT_PRESENT ? stdout : NULL;
}

static FILE *inventory_error_output(const struct inventory_options *config)
{
    // Never route a proxy failure message onto OpenSSH's descriptor channel.
    if (config->mode == MODE_FDPASS || (standard_streams & STDERR_PRESENT))
        return stderr;
    return inspection_output();
}

static int output_failure(FILE *stream, int error);

static int inventory_args(const unsigned char *input, size_t size, size_t payload,
                          struct inventory_options *config)
{
    size_t text_bound = (size - payload) * 6 + 2048;
    size_t capacity = CLI_REPLY + text_bound;
    size_t scratch = CLI_SCRATCH_PREFIX + text_bound;
    unsigned char *output = malloc(capacity + scratch);
    if (!output)
        return -1;
    uint64_t n = hepta_ssh_proxy_diagnostics(input, size, output, capacity, output + capacity, scratch);
    int status = -1;
    if (n >= CLI_REPLY && n <= capacity && memcmp(output, "HSPCLP02", 8) == 0) {
        uint64_t state = word(output + 8);
        uint64_t destination = word(output + 56);
        if ((state == 1 || state == 2) && destination == 0 && n == CLI_REPLY) {
            status = (int)state;
        } else if ((state == 1 || state == 2) && n > CLI_REPLY
                   && (destination == STDOUT_PRESENT || destination == STDERR_PRESENT)
                   && (standard_streams & destination)) {
            FILE *stream = destination == STDOUT_PRESENT ? stdout : stderr;
            size_t text = (size_t)n - CLI_REPLY;
            status = flush_bytes(stream, output + CLI_REPLY, text) == 0
                ? (int)state : output_failure(stream, errno);
        } else if (state == 0 && destination == 0 && n == CLI_REPLY) {
            uint64_t path = word(output + 16), peer = word(output + 24);
            uint64_t port = word(output + 32), mode = word(output + 40), verbose = word(output + 48);
            if (path >= payload && path < size && peer >= payload && peer < size
                && (port == UINT64_MAX || (port > 0 && port <= PORT_OUT_OF_RANGE))
                && mode <= MODE_PROBE && verbose <= 1) {
                *config = (struct inventory_options){
                    .path = (const char *)input + path, .peer = (const char *)input + peer,
                    .port = port, .mode = (int)mode, .verbose = (int)verbose,
                };
                status = 0;
            }
        }
    }
    free(output);
    return status;
}

struct inventory_refusal {
    const unsigned char *message;
    size_t size;
    int kind;
};

static ssize_t inventory_plan(const struct inventory_options *config, unsigned char *output,
                              struct inventory_refusal *refusal)
{
    static unsigned char input[INVENTORY_HEADER + INVENTORY_MAX + 1];
    static unsigned char reply[DIAG_PAYLOAD_MAX + 16];
    inventory_header(input, 2, config->port, config->peer);
    ssize_t read = read_input(config->path, input + INVENTORY_HEADER, INVENTORY_MAX, &refusal->kind);
    if (read < 0)
        return -1;
    uint64_t produced = hepta_ssh_proxy_inventory(input, INVENTORY_HEADER + (size_t)read,
        reply, sizeof(reply), inventory_workspace, sizeof(inventory_workspace));
    if (produced < HEADER || produced > PLAN_MAX || memcmp(reply, "HSPPRQ01", 8) != 0) {
        refusal->kind = ERROR_TEXT;
        refusal->message = (const unsigned char *)"invalid SSH inventory or peer";
        refusal->size = strlen((const char *)refusal->message);
        if (produced >= 16 && produced <= sizeof(reply) && word(reply + 8) == produced - 16) {
            if (memcmp(reply, "HSINVE01", 8) == 0)
                refusal->kind = ERROR_DUPLICATE;
            else if (memcmp(reply, "HSINVE02", 8) == 0)
                refusal->kind = ERROR_CONFIG;
            else if (produced > 16 && memcmp(reply, "HSINVE03", 8) == 0)
                refusal->kind = ERROR_INTEGER_RESOURCE;
            else
                return -1;
            refusal->message = reply + 16;
            refusal->size = (size_t)produced - 16;
        }
        return -1;
    }
    memcpy(output, reply, produced);
    return (ssize_t)produced;
}

static int clock_ns(uint64_t *now)
{
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) < 0)
        return -1;
    *now = (uint64_t)ts.tv_sec * UINT64_C(1000000000) + (uint64_t)ts.tv_nsec;
    return 0;
}

static uint64_t elapsed_since(uint64_t start)
{
    uint64_t now;
    return clock_ns(&now) == 0 && now > start ? now - start : 0;
}

static int clock_policy(uint64_t operation, uint64_t end, uint64_t duration,
                        uint64_t *deadline, double *budget)
{
    uint64_t nanoseconds;
    if (clock_ns(&nanoseconds) < 0)
        return -1;
    // Round once from the Linux monotonic nanoseconds, as CPython does.
    double now = (double)nanoseconds / 1000000000.0;
    unsigned char input[40], output[HEADER];
    request(input, operation);
    memcpy(input + 16, &now, sizeof(now));
    put(input + 24, end);
    put(input + 32, duration);
    if (policy(input, operation == ATTEMPT ? 40 : 32, output, sizeof(output)) < 0)
        return -1;
    uint64_t status = word(output + 8);
    if (status != 0) {
        errno = status == EXPIRED ? ETIMEDOUT : EPROTO;
        return -1;
    }
    *deadline = word(output + 16);
    if (budget)
        *budget = seconds(word(output + 24));
    return 0;
}

static struct timespec kernel_timeout(double budget)
{
    time_t whole = (time_t)budget;
    double nanoseconds = (budget - (double)whole) * 1000000000.0;
    long rounded = (long)nanoseconds;
    rounded += nanoseconds > (double)rounded;
    return (struct timespec){whole + rounded / 1000000000L, rounded % 1000000000L};
}

static int wait_socket(int fd, short events, uint64_t deadline)
{
    struct pollfd poll = {.fd = fd, .events = events};
    int waited = 0;
    for (;;) {
        double budget;
        if (clock_policy(REMAINING, deadline, 0, &deadline, &budget) < 0)
            return !waited && errno == ETIMEDOUT ? EXPIRED_BEFORE_POLL : -1;
        struct timespec limit = kernel_timeout(budget);
        waited = 1;
        int ready = ppoll(&poll, 1, &limit, NULL);
        if (ready > 0)
            return 0;
        if (ready < 0 && errno != EINTR)
            return -1;
    }
}

static socklen_t socket_address(struct sockaddr_storage *result, int family,
                                const unsigned char *address, uint16_t port, unsigned int scope)
{
    if (family == AF_INET) {
        struct sockaddr_in value = {.sin_family = AF_INET, .sin_port = htons(port)};
        memcpy(&value.sin_addr, address, 4);
        memcpy(result, &value, sizeof(value));
        return sizeof(value);
    }
    struct sockaddr_in6 value = {.sin6_family = AF_INET6, .sin6_port = htons(port),
                                 .sin6_scope_id = scope};
    memcpy(&value.sin6_addr, address, 16);
    memcpy(result, &value, sizeof(value));
    return sizeof(value);
}

static int peek_banner(int fd, uint64_t deadline, struct observation *observed)
{
    unsigned char input[BANNER_HEADER + BANNER_MAX], output[HEADER];
    int partial = 0;
    request(input, BANNER);
    for (;;) {
        int ready = wait_socket(fd, POLLIN, deadline);
        if (ready < 0) {
            if (errno == ETIMEDOUT)
                observed->kind = partial || ready == EXPIRED_BEFORE_POLL ? ERR_BANNER_TIMEOUT : ERR_TIMEOUT;
            return -1;
        }
        ssize_t count = recv(fd, input + BANNER_HEADER, BANNER_MAX, MSG_PEEK);
        if (count < 0) {
            if (errno == EAGAIN || errno == EINTR)
                continue;
            return -1;
        }
        if (policy(input, BANNER_HEADER + (size_t)count, output, sizeof(output)) < 0)
            return -1;
        uint64_t status = word(output + 8);
        if (status == 0) {
            size_t offset = word(output + 16), size = word(output + 24);
            if (size > 253 || offset > (size_t)count || size > (size_t)count - offset) {
                errno = EPROTO;
                return -1;
            }
            memcpy(observed->banner, input + BANNER_HEADER + offset, size);
            observed->banner_size = size;
            return 0;
        }
        if (status != NEED_MORE) {
            if (status >= PEER_CLOSED && status <= 5)
                observed->kind = status - PEER_CLOSED + ERR_CLOSED;
            errno = status == PEER_CLOSED ? ECONNRESET : EPROTO;
            return -1;
        }
        partial = 1;
        // MSG_PEEK leaves partial input readable. Match the original short rest.
        double budget;
        if (clock_policy(REMAINING, deadline, 0, &deadline, &budget) < 0) {
            if (errno == ETIMEDOUT)
                observed->kind = ERR_BANNER_TIMEOUT;
            return -1;
        }
        struct timespec pause = kernel_timeout(budget < 0.01 ? budget : 0.01);
        if (nanosleep(&pause, NULL) < 0 && errno != EINTR)
            return -1;
    }
}

static int connect_endpoint(int fd, int family, const unsigned char *row, uint64_t deadline,
                            struct observation *observed)
{
    uint64_t flags = word(row + 32);
    const char *interface = (const char *)row + 72;
    unsigned int index = 0;
    if (*interface) {
        index = if_nametoindex(interface);
        if (!index || setsockopt(fd, SOL_SOCKET, SO_BINDTODEVICE, interface, strlen(interface) + 1) < 0) {
            if (flags & REQUIRE_INTERFACE)
                return -1;
            int error = errno;
            observed->warning = (uint64_t)error;
            snprintf(observed->warning_text, sizeof(observed->warning_text), "%s", strerror(error));
            index = 0;
        } else {
            observed->interface_bound = 1;
        }
    }
    struct sockaddr_storage address;
    if (flags & HAS_SOURCE) {
        socklen_t length = socket_address(&address, family, row + 56, 0,
                                         flags & SOURCE_SCOPE ? index : 0);
        if (bind(fd, (const struct sockaddr *)&address, length) < 0)
            return -1;
    }
    socklen_t length = socket_address(&address, family, row + 40, (uint16_t)word(row + 24),
                                     flags & TARGET_SCOPE ? index : 0);
    if (connect(fd, (const struct sockaddr *)&address, length) < 0) {
        if (errno != EINPROGRESS && errno != EINTR)
            return -1;
        if (wait_socket(fd, POLLOUT, deadline) < 0) {
            if (errno == ETIMEDOUT)
                observed->kind = ERR_TIMEOUT;
            return -1;
        }
        int error;
        for (;;) {
            length = sizeof(error);
            if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &error, &length) == 0)
                break;
            if (errno != EINTR)
                return -1;
            // An interrupted observation is not a completed connection error.
            // Keep observing this socket within the original attempt deadline.
            if (clock_policy(REMAINING, deadline, 0, &deadline, NULL) < 0) {
                if (errno == ETIMEDOUT)
                    observed->kind = ERR_TIMEOUT;
                return -1;
            }
        }
        if (error) {
            errno = error;
            return -1;
        }
    }
    if ((flags & CHECK_BANNER) && peek_banner(fd, deadline, observed) < 0)
        return -1;
    int file_flags = fcntl(fd, F_GETFL);
    return file_flags < 0 ? -1 : fcntl(fd, F_SETFL, file_flags & ~O_NONBLOCK);
}

static int pass_descriptor(int fd)
{
    char zero = 0;
    struct iovec payload = {.iov_base = &zero, .iov_len = 1};
    union {
        struct cmsghdr alignment;
        char data[CMSG_SPACE(sizeof(int))];
    } control = {0};
    struct msghdr message = {.msg_iov = &payload, .msg_iovlen = 1,
                             .msg_control = control.data, .msg_controllen = sizeof(control.data)};
    struct cmsghdr *header = CMSG_FIRSTHDR(&message);
    header->cmsg_level = SOL_SOCKET;
    header->cmsg_type = SCM_RIGHTS;
    header->cmsg_len = CMSG_LEN(sizeof(int));
    memcpy(CMSG_DATA(header), &fd, sizeof(fd));
    // Linux returns EINTR only before any bytes or ancillary data were sent.
    ssize_t sent;
    do {
        sent = sendmsg(STDOUT_FILENO, &message, MSG_NOSIGNAL);
    } while (sent < 0 && errno == EINTR);
    if (sent == 1)
        return 0;
    if (sent >= 0)
        errno = EIO;
    return -1;
}

static int observe_address(int fd, int remote, struct observed_address *out)
{
    struct sockaddr_storage address = {0};
    socklen_t size = sizeof(address);
    int rc = remote ? getpeername(fd, (struct sockaddr *)&address, &size)
                    : getsockname(fd, (struct sockaddr *)&address, &size);
    if (rc < 0)
        return -1;
    const void *ip;
    if (address.ss_family == AF_INET && size == sizeof(struct sockaddr_in)) {
        const struct sockaddr_in *inet = (const struct sockaddr_in *)&address;
        out->port = ntohs(inet->sin_port);
        ip = &inet->sin_addr;
    } else if (address.ss_family == AF_INET6 && size == sizeof(struct sockaddr_in6)) {
        const struct sockaddr_in6 *inet = (const struct sockaddr_in6 *)&address;
        out->port = ntohs(inet->sin6_port);
        out->flow = ntohl(inet->sin6_flowinfo) & 0xfffff;
        out->scope = inet->sin6_scope_id;
        ip = &inet->sin6_addr;
    } else {
        errno = EAFNOSUPPORT;
        return -1;
    }
    if (!inet_ntop(address.ss_family, ip, out->text, sizeof(out->text)))
        return -1;
    out->size = strlen(out->text);
    return 0;
}

static unsigned char diag_input[DIAG_HEADER + DIAG_PAYLOAD_MAX];

static void diag_header(const char *peer, uint64_t mode)
{
    size_t size = peer ? strnlen(peer, 64) : 0;
    memset(diag_input, 0, DIAG_HEADER);
    memcpy(diag_input, "HSPDRQ01", 8);
    put(diag_input + 8, mode);
    put(diag_input + 56, size);
    if (size)
        memcpy(diag_input + 64, peer, size);
}

static uint64_t render_diagnostics(size_t size, void *output, size_t capacity)
{
    static unsigned char scratch[DIAG_WORK];
    return hepta_ssh_proxy_diagnostics(diag_input, size, output, capacity, scratch, sizeof(scratch));
}

static int output_failure(FILE *stream, int error)
{
    if (stream == stdout) {
        // The failed stderr path cannot report its own failure. A failed
        // stdout flush has one best-effort diagnostic, never another write
        // to the failed stdout (which might be the client channel).
        const char *message = strerror(error);
        size_t size = strnlen(message, FLUSH_ERROR_MAX);
        diag_header(NULL, DIAG_STDOUT_FLUSH);
        put(diag_input + 32, (uint64_t)error);
        put(diag_input + 48, error == EPIPE ? FLUSH_PIPE : (error == EAGAIN ? FLUSH_BLOCKING : FLUSH_OS));
        memcpy(diag_input + DIAG_HEADER, message, size);
        unsigned char output[512];
        uint64_t n = render_diagnostics(DIAG_HEADER + size, output, sizeof(output));
        if (n && n <= sizeof(output))
            flush_bytes(stderr, output, (size_t)n);
    }
    return OUTPUT_FAILURE;
}

static int write_diagnostics(size_t size, FILE *stream)
{
    static unsigned char output[DIAG_WORK];
    uint64_t n = render_diagnostics(size, output, sizeof(output));
    if (!n || n > sizeof(output)) {
        static const char refusal[] = "hepta-ssh-fdpass: refused diagnostic frame\n";
        return flush_bytes(stderr, refusal, sizeof(refusal) - 1) == 0
            ? -1 : output_failure(stderr, errno);
    }
    return flush_bytes(stream, output, (size_t)n) == 0 ? 0 : output_failure(stream, errno);
}

static int fatal_diagnostic(FILE *stream, const char *peer, const void *message, size_t size, int kind,
                            int error, const char *path)
{
    size_t peer_size = peer ? strlen(peer) : 0;
    size_t path_size = path ? strlen(path) : 0;
    size_t extra_peer = peer_size > 64 ? peer_size : 0;
    if (size + path_size + extra_peer > DIAG_PAYLOAD_MAX)
        return 2;
    diag_header(extra_peer ? NULL : peer, DIAG_ERROR);
    put(diag_input + 16, extra_peer);
    put(diag_input + 24, path_size);
    put(diag_input + 32, (uint64_t)error);
    put(diag_input + 48, (uint64_t)kind);
    if (size)
        memcpy(diag_input + DIAG_HEADER, message, size);
    if (path_size)
        memcpy(diag_input + DIAG_HEADER + size, path, path_size);
    if (extra_peer)
        memcpy(diag_input + DIAG_HEADER + size + path_size, peer, extra_peer);
    int status = write_diagnostics(DIAG_HEADER + size + path_size + extra_peer, stream);
    return status == OUTPUT_FAILURE ? status : 2;
}

static int fatal(const char *peer, const char *message)
{
    return fatal_diagnostic(stderr, peer, message, strlen(message), ERROR_TEXT, 0, NULL);
}

static int fatal_errno(const char *peer, int error)
{
    const char *message = strerror(error);
    return fatal_diagnostic(stderr, peer, message, strlen(message), ERROR_ERRNO, error, NULL);
}

static int fatal_inventory(const struct inventory_options *config, struct inventory_refusal refusal,
                           const char *path, int error)
{
    FILE *stream = inventory_error_output(config);
    if (refusal.kind == ERROR_PATH || refusal.kind == ERROR_ERRNO) {
        const char *message = strerror(error);
        return fatal_diagnostic(stream, config->peer, message, strlen(message), refusal.kind, error,
                                refusal.kind == ERROR_PATH ? path : NULL);
    }
    if (refusal.kind == ERROR_INTEGER_RESOURCE) {
        if (flush_bytes(stderr, refusal.message, refusal.size) == 0)
            return 1;
        return output_failure(stderr, errno);
    }
    return fatal_diagnostic(stream, config->peer, refusal.message, refusal.size, refusal.kind, 0, NULL);
}

static int write_show(const char *peer, const unsigned char *plan, size_t count)
{
    diag_header(peer, DIAG_SHOW);
    put(diag_input + 16, count);
    put(diag_input + 40, word(plan + 24));
    memcpy(diag_input + DIAG_HEADER, plan + HEADER, count * ROW);
    int status = write_diagnostics(DIAG_HEADER + count * ROW, inspection_output());
    return status < 0 ? 2 : status;
}

static int write_report(const struct inventory_options *config, const unsigned char *plan,
                        const struct observation *observed, size_t attempts,
                        size_t selected, uint64_t elapsed, int expired)
{
    size_t count = word(plan + 16);
    diag_header(config->peer, DIAG_REPORT);
    put(diag_input + 16, count);
    put(diag_input + 24, attempts);
    put(diag_input + 32, selected);
    put(diag_input + 40, elapsed);
    put(diag_input + 48, (uint64_t)expired);
    memcpy(diag_input + DIAG_HEADER, plan + HEADER, count * ROW);
    memcpy(diag_input + DIAG_HEADER + count * ROW, observed, attempts * sizeof(*observed));
    return write_diagnostics(DIAG_HEADER + count * ROW + attempts * sizeof(*observed),
                             config->mode == MODE_PROBE ? inspection_output() : stderr);
}

static int dial(const struct inventory_options *config, const unsigned char *plan, size_t count)
{
    struct observation observed[16] = {0};
    size_t attempts = 0, selected = 0;
    uint64_t started, deadline;
    if (clock_ns(&started) < 0 || clock_policy(START, word(plan + 24), 0, &deadline, NULL) < 0)
        return fatal(config->peer, "could not start SSH deadline");
    int connected = -1, warning = 0, expired = 0;
    while (attempts < count) {
        const unsigned char *row = plan + HEADER + attempts * ROW;
        uint64_t attempt_started, attempt_end;
        if (clock_ns(&attempt_started) < 0)
            return fatal(config->peer, "could not observe SSH attempt clock");
        if (clock_policy(ATTEMPT, deadline, word(row + 8), &attempt_end, NULL) < 0) {
            if (errno != ETIMEDOUT)
                return fatal(config->peer, "could not start SSH attempt deadline");
            expired = 1;
            break;
        }
        struct observation *record = &observed[attempts++];
        int family = word(row + 16) == 4 ? AF_INET : AF_INET6;
        int fd = socket(family, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
        if (fd >= 0 && connect_endpoint(fd, family, row, attempt_end, record) == 0
            && observe_address(fd, 0, &record->local) == 0
            && observe_address(fd, 1, &record->remote) == 0) {
            record->connected = 1;
            connected = fd;
            selected = attempts;
        } else {
            int error = errno;
            if (fd >= 0)
                close(fd);
            if (record->kind < ERR_TIMEOUT)
                record->error = (uint64_t)error;
            if (record->kind == ERR_GENERIC)
                snprintf(record->error_text, sizeof(record->error_text), "%s", strerror(error));
        }
        record->elapsed = elapsed_since(attempt_started);
        warning |= record->warning != 0;
        if (connected >= 0)
            break;
    }
    uint64_t ignored;
    if (!selected && !expired && clock_policy(REMAINING, deadline, 0, &ignored, NULL) < 0)
        expired = errno == ETIMEDOUT;
    int status = selected ? 0 : 1;
    if (config->mode == MODE_PROBE || config->verbose || !selected || warning) {
        int reported = write_report(config, plan, observed, attempts, selected, elapsed_since(started), expired);
        if (reported != 0)
            status = reported < 0 ? 2 : reported;
    }
    if (connected >= 0) {
        // Probe owns and closes the socket; fd-pass transfers it exactly once.
        if (status == 0 && config->mode == MODE_FDPASS && pass_descriptor(connected) < 0)
            status = fatal_errno(config->peer, errno);
        close(connected);
    }
    return status;
}

static int run_proxy(const struct inventory_options *config, int typed)
{
    if (!typed) {
        uint64_t peer;
        if (inventory_peer(config->peer, &peer) < 0)
            return fatal(config->peer, "refused HIA argument frame");
        if (!peer)
            return fatal_diagnostic(inventory_error_output(config), config->peer, NULL, 0, ERROR_PEER, 0, NULL);
        if (config->port == PORT_OUT_OF_RANGE)
            return fatal_diagnostic(inventory_error_output(config), config->peer, NULL, 0, ERROR_PORT, 0, NULL);
    }
    unsigned char input[PLAN_MAX + 1], plan[PLAN_MAX];
    struct inventory_refusal refusal = {0};
    const char *path = config->path;
    ssize_t size = typed ? read_input(path, input, PLAN_MAX, &refusal.kind)
                         : inventory_plan(config, input, &refusal);
    if (size < 0)
        return fatal_inventory(config, refusal, path, errno);
    if (size < HEADER || word(input + 8) != PLAN)
        return fatal(config->peer, "not an HIA plan request");
    ssize_t produced = policy(input, (size_t)size, plan, sizeof(plan));
    if (produced < 0)
        return fatal(config->peer, "refused HIA plan");
    uint64_t count = word(plan + 16);
    if (word(plan + 8) != 0 || !count || count > 16 || (size_t)produced != HEADER + count * ROW)
        return fatal(config->peer, "invalid HIA plan reply");
    if (config->mode == MODE_SHOW)
        return write_show(config->peer, plan, (size_t)count);
    if (config->mode == MODE_FDPASS) {
        int domain;
        socklen_t domain_size = sizeof(domain);
        if (getsockopt(STDOUT_FILENO, SOL_SOCKET, SO_DOMAIN, &domain, &domain_size) < 0)
            return fatal_errno(config->peer, errno);
        if (domain != AF_UNIX)
            return fatal(config->peer, "stdout is not an OpenSSH Unix fd-pass channel; use --probe or --show");
    }
    return dial(config, plan, (size_t)count);
}

int main(int argc, char **argv)
{
    // Treat closed output as an observed I/O failure, not process death.
    // The handoff itself also uses MSG_NOSIGNAL, including its error path.
    struct sigaction no_sigpipe = {.sa_handler = SIG_IGN};
    sigemptyset(&no_sigpipe.sa_mask);
    if (sigaction(SIGPIPE, &no_sigpipe, NULL) < 0)
        return 2;
    standard_streams = (fcntl(STDOUT_FILENO, F_GETFD) >= 0 ? STDOUT_PRESENT : 0)
                     | (fcntl(STDERR_FILENO, F_GETFD) >= 0 ? STDERR_PRESENT : 0);

    // Explicit opt-in keeps a single public positional argument on the CLI
    // refusal path, not on the retained typed-plan qualification path.
    static const char typed_prefix[] = "--native-typed-plan=";
    if (argc == 2 && strncmp(argv[1], typed_prefix, sizeof(typed_prefix) - 1) == 0) {
        const struct inventory_options typed = {
            .path = argv[1] + sizeof(typed_prefix) - 1, .mode = MODE_FDPASS,
        };
        return run_proxy(&typed, 1);
    }

    size_t size, payload;
    unsigned char *input = pack_argv(argc - 1, argv + 1, &size, &payload);
    if (!input)
        return fatal(NULL, "could not frame SSH arguments");
    struct inventory_options config;
    int parsed = inventory_args(input, size, payload, &config);
    int status;
    if (parsed < 0)
        status = fatal(NULL, "refused HIA command-line frame");
    else if (parsed == 0)
        status = run_proxy(&config, 0);
    else
        status = parsed == 1 ? 0 : parsed;
    free(input);
    return status;
}
