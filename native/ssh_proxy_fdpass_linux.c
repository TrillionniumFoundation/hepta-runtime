// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
// Linux x86-64 syscall capsule for the HIA typed SSH proxy policy.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <net/if.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

enum {
    HEADER = 32, ROW = 136, PLAN_MAX = HEADER + 16 * ROW,
    BANNER_HEADER = 16, BANNER_MAX = 8192,
    PLAN = 0, START = 1, ATTEMPT = 2, REMAINING = 3, BANNER = 4,
    EXPIRED = 1, NEED_MORE = 2, PEER_CLOSED = 3,
    HAS_SOURCE = 1, REQUIRE_INTERFACE = 2, CHECK_BANNER = 4,
    TARGET_SCOPE = 8, SOURCE_SCOPE = 16,
};

// The exact flat HIA image is linked in an RX section as one SysV ABI entry.
extern uint64_t hepta_ssh_proxy_policy(const void *, uint64_t, void *, uint64_t, void *, uint64_t);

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

static ssize_t read_plan(const char *path, unsigned char *input)
{
    int descriptor = open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (descriptor < 0)
        return -1;
    struct stat before, after;
    int saved_errno;
    ssize_t used = -1;
    if (fstat(descriptor, &before) < 0)
        goto done;
    if (!S_ISREG(before.st_mode) || (before.st_uid != 0 && before.st_uid != geteuid())
        || (before.st_mode & 022) || before.st_size < HEADER || before.st_size > PLAN_MAX) {
        errno = EINVAL;
        goto done;
    }
    size_t at = 0;
    while (at < PLAN_MAX + 1) {
        ssize_t got = read(descriptor, input + at, PLAN_MAX + 1 - at);
        if (got == 0)
            break;
        if (got < 0) {
            if (errno == EINTR)
                continue;
            goto done;
        }
        at += (size_t)got;
    }
    if (fstat(descriptor, &after) < 0)
        goto done;
    if (at != (size_t)before.st_size || before.st_size != after.st_size
        || before.st_mode != after.st_mode || before.st_uid != after.st_uid
        || before.st_mtim.tv_sec != after.st_mtim.tv_sec
        || before.st_mtim.tv_nsec != after.st_mtim.tv_nsec
        || before.st_ctim.tv_sec != after.st_ctim.tv_sec
        || before.st_ctim.tv_nsec != after.st_ctim.tv_nsec) {
        errno = EINVAL;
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

static int clock_policy(uint64_t operation, uint64_t end, uint64_t duration,
                        uint64_t *deadline, double *budget)
{
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) < 0)
        return -1;
    // Round once from the Linux monotonic nanoseconds, as CPython does.
    uint64_t nanoseconds = (uint64_t)ts.tv_sec * UINT64_C(1000000000) + (uint64_t)ts.tv_nsec;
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
    for (;;) {
        double budget;
        if (clock_policy(REMAINING, deadline, 0, &deadline, &budget) < 0)
            return -1;
        struct timespec limit = kernel_timeout(budget);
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

static int peek_banner(int fd, uint64_t deadline)
{
    unsigned char input[BANNER_HEADER + BANNER_MAX], output[HEADER];
    request(input, BANNER);
    for (;;) {
        if (wait_socket(fd, POLLIN, deadline) < 0)
            return -1;
        ssize_t count = recv(fd, input + BANNER_HEADER, BANNER_MAX, MSG_PEEK);
        if (count < 0) {
            if (errno == EAGAIN || errno == EINTR)
                continue;
            return -1;
        }
        if (policy(input, BANNER_HEADER + (size_t)count, output, sizeof(output)) < 0)
            return -1;
        uint64_t status = word(output + 8);
        if (status == 0)
            return 0;
        if (status != NEED_MORE) {
            errno = status == PEER_CLOSED ? ECONNRESET : EPROTO;
            return -1;
        }
        // MSG_PEEK leaves partial input readable. Match the original short rest.
        double budget;
        if (clock_policy(REMAINING, deadline, 0, &deadline, &budget) < 0)
            return -1;
        struct timespec pause = kernel_timeout(budget < 0.01 ? budget : 0.01);
        if (nanosleep(&pause, NULL) < 0 && errno != EINTR)
            return -1;
    }
}

static int connect_endpoint(int fd, int family, const unsigned char *row, uint64_t deadline)
{
    uint64_t flags = word(row + 32);
    const char *interface = (const char *)row + 72;
    unsigned int index = 0;
    if (*interface) {
        index = if_nametoindex(interface);
        if (!index || setsockopt(fd, SOL_SOCKET, SO_BINDTODEVICE, interface, strlen(interface) + 1) < 0) {
            if (flags & REQUIRE_INTERFACE)
                return -1;
            fprintf(stderr, "hepta-ssh-fdpass: best-effort interface: %s\n", strerror(errno));
            index = 0;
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
        if (wait_socket(fd, POLLOUT, deadline) < 0)
            return -1;
        int error;
        length = sizeof(error);
        if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &error, &length) < 0)
            return -1;
        if (error) {
            errno = error;
            return -1;
        }
    }
    if ((flags & CHECK_BANNER) && peek_banner(fd, deadline) < 0)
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
    ssize_t sent = sendmsg(STDOUT_FILENO, &message, MSG_NOSIGNAL);
    if (sent == 1)
        return 0;
    if (sent >= 0)
        errno = EIO;
    return -1;
}

static int report(const char *operation, int status)
{
    fprintf(stderr, "hepta-ssh-fdpass: %s: %s\n", operation, strerror(errno));
    return status;
}

int main(int argc, char **argv)
{
    if (argc != 2) {
        fputs("usage: hepta-ssh-fdpass <admitted-typed-plan>\n", stderr);
        return 2;
    }
    int domain;
    socklen_t domain_size = sizeof(domain);
    if (getsockopt(STDOUT_FILENO, SOL_SOCKET, SO_DOMAIN, &domain, &domain_size) < 0)
        return report("stdout is not a Unix fd-pass channel", 2);
    if (domain != AF_UNIX) {
        errno = EAFNOSUPPORT;
        return report("stdout is not a Unix fd-pass channel", 2);
    }
    unsigned char input[PLAN_MAX + 1], plan[PLAN_MAX];
    ssize_t size = read_plan(argv[1], input);
    if (size < 0)
        return report("read typed plan", 2);
    if (word(input + 8) != PLAN) {
        errno = EPROTO;
        return report("not an HIA plan request", 2);
    }
    ssize_t produced = policy(input, (size_t)size, plan, sizeof(plan));
    if (produced < 0)
        return report("refused HIA plan", 2);
    uint64_t count = word(plan + 16);
    if (word(plan + 8) != 0 || !count || count > 16 || (size_t)produced != HEADER + count * ROW) {
        errno = EPROTO;
        return report("invalid HIA plan reply", 2);
    }
    uint64_t deadline;
    if (clock_policy(START, word(plan + 24), 0, &deadline, NULL) < 0)
        return report("start HIA deadline", 2);
    for (uint64_t slot = 0; slot < count; ++slot) {
        const unsigned char *row = plan + HEADER + slot * ROW;
        uint64_t attempt_end;
        if (clock_policy(ATTEMPT, deadline, word(row + 8), &attempt_end, NULL) < 0)
            return report("no eligible endpoint before HIA deadline", errno == ETIMEDOUT ? 1 : 2);
        int family = word(row + 16) == 4 ? AF_INET : AF_INET6;
        int fd = socket(family, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
        if (fd < 0) {
            report("socket", 1);
            continue;
        }
        if (connect_endpoint(fd, family, row, attempt_end) == 0) {
            // Never try another endpoint once the one-way custody transfer starts.
            int status = pass_descriptor(fd) < 0 ? report("send socket descriptor", 2) : 0;
            close(fd);
            return status;
        }
        report("endpoint failed", 1);
        close(fd);
    }
    fputs("hepta-ssh-fdpass: no eligible reachable endpoint\n", stderr);
    return 1;
}
