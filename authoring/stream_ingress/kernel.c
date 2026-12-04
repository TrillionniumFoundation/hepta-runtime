/* Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0 */
/* Freestanding Linux x86-64 buffer and syscall adapter. HIA admits the transfer. */
#include <stddef.h>
#include <stdint.h>

#include "layout.h"

struct span {
    void *data;
    size_t size;
};

struct message {
    void *name;
    uint32_t name_size;
    struct span *spans;
    size_t count;
    void *control;
    size_t control_size;
    uint32_t flags;
};

struct rights {
    size_t size;
    int level;
    int type;
    int fds[6];
};

_Static_assert(sizeof(struct message) == 56, "Linux x86-64 msghdr");
_Static_assert(offsetof(struct message, control_size) == 40, "msg_controllen");
_Static_assert(offsetof(struct message, flags) == 48, "msg_flags");
_Static_assert(sizeof(struct rights) == 40 && offsetof(struct rights, fds) == 16,
               "Linux x86-64 cmsghdr");

extern uint32_t ingress_image(const void *, size_t, void *, size_t, void *, size_t);
extern uint32_t json_image(const void *, size_t, void *, size_t, void *, size_t);

__asm__(".pushsection .text.hia,\"ax\",@progbits\n"
        ".balign 16\n"
        "ingress_image:\n.incbin \"ingress.bin\"\n"
        ".balign 16\n"
        "json_image:\n.incbin \"json.bin\"\n"
        ".popsection\n");

static __attribute__((aligned(64))) unsigned char work[WORK];
static __attribute__((aligned(64))) unsigned char json_work[64 * 1024 * 1024];
static __attribute__((aligned(8))) uint64_t frame[FRAME / 8], action[5];
static int proc_root = -1;
static long packet_size;

static long call(long syscall_number, long a, long b, long c, long d, long e)
{
    register long r10 __asm__("r10") = d;
    register long r8 __asm__("r8") = e;
    long result;
    __asm__ volatile("syscall" : "=a"(result)
                     : "a"(syscall_number), "D"(a), "S"(b), "d"(c), "r"(r10), "r"(r8)
                     : "rcx", "r11", "memory", "cc");
    return result;
}

static long fstat_to(int fd, unsigned char *out)
{
    return call(5, fd, (long)out, 0, 0, 0);
}

static void put(int offset, uint64_t value)
{
    *(uint64_t *)(work + offset) = value;
}

static long read_up_to(int fd, void *out, size_t cap)
{
    char *bytes = out;
    size_t at = 0;
    while (at < cap) {
        long n = call(0, fd, (long)(bytes + at), cap - at, 0, 0);
        if (n == -4)
            continue;
        if (n <= 0)
            return n < 0 ? n : (long)at;
        at += (size_t)n;
    }
    return (long)at;
}

static long option(int fd, int key, void *out, unsigned int size)
{
    unsigned int actual = size;
    long result = call(55, fd, 1, key, (long)out, (long)&actual);
    return result == 0 && actual != size ? -22 : result;
}

static long endpoint(uint64_t fd)
{
    unsigned int type = 0, domain = 0;
    if (fd != 3 && fd != 4)
        return -22;
    long result = option((int)fd, 3, &type, sizeof(type));
    if (result == 0)
        result = option((int)fd, 39, &domain, sizeof(domain));
    if (result == 0)
        result = option((int)fd, 17, work + CREDENTIALS, 12);
    if (result == 0)
        result = fstat_to((int)fd, work + ENDPOINT_STAT);
    put(ENDPOINT, type);
    put(ENDPOINT + 8, domain);
    return result;
}

static long wait_packet(uint64_t remaining)
{
    struct { int fd; short events, revents; } poll = {3, 1, 0};
    long timeout[2];
    if (remaining == 0 || remaining > 5000000000)
        return -22;
    timeout[0] = (long)(remaining / 1000000000);
    timeout[1] = (long)(remaining % 1000000000);
    return call(271, (long)&poll, 1, (long)timeout, 0, 0);
}

static long receive_packet(void)
{
    struct span io = {work + MESSAGE_RAW + 24, PACKET};
    struct message *msg = (void *)(work + MESSAGE_HEADER);
    *msg = (struct message){.spans = &io, .count = 1, .control = work + CMSG,
                            .control_size = sizeof(struct rights)};
    packet_size = call(47, 3, (long)msg, 0x40000040, 0, 0);
    return packet_size;
}

static long canonicalize(uint64_t which)
{
    if (which > 1)
        return -22;
    long count = which ? packet_size : (long)frame[1];
    size_t cap = which ? PACKET : REQUEST_CAP;
    int input = which ? MESSAGE_RAW : REQUEST_RAW;
    int output = which ? MESSAGE_VALUE : REQUEST_VALUE;
    if (count <= 0 || (size_t)count > cap)
        return -22;
    put(input, UINT64_C(0x323030534d534a48)); /* HJSMS002 */
    put(input + 8, 1);
    put(input + 16, (uint64_t)count);
    return json_image(work + input, count + 24, work + output, cap + 32,
                      json_work, sizeof(json_work));
}

static long read_proc(int base, const char *name, int buffer, size_t cap)
{
    long fd = call(257, base, (long)name, 657408, 0, 0);
    if (fd < 0)
        return fd;
    long result = read_up_to((int)fd, work + buffer, cap);
    call(3, fd, 0, 0, 0, 0);
    return result;
}

static long open_proc(void)
{
    unsigned long fs[16];
    long fd = call(257, -100, (long)"/proc", 720896, 0, 0);
    if (fd < 0)
        return fd;
    if (call(138, fd, (long)fs, 0, 0, 0) != 0 || fs[0] != 0x9fa0) {
        call(3, fd, 0, 0, 0, 0);
        return -22;
    }
    proc_root = (int)fd;
    return read_proc(proc_root, "sys/kernel/random/boot_id", PROC_BOOT, 64);
}

static long open_pid(uint64_t pid)
{
    char path[11];
    size_t start = sizeof(path) - 1;
    if (proc_root < 0 || pid <= 1 || pid > 2147483647)
        return -22;
    path[start] = 0;
    do {
        path[--start] = (char)('0' + pid % 10);
        pid /= 10;
    } while (pid);
    return call(257, proc_root, (long)(path + start), 720896, 0, 0);
}

static long sample(uint64_t pid)
{
    long fd = open_pid(pid);
    if (fd < 0)
        return fd;
    long a = read_proc((int)fd, "stat", PROC_STAT_A, 4096);
    long uid = read_proc((int)fd, "status", PROC_STATUS, 4096);
    long b = read_proc((int)fd, "stat", PROC_STAT_B, 4096);
    call(3, fd, 0, 0, 0, 0);
    if (a <= 0 || uid <= 0 || b <= 0)
        return -5;
    put(M_STAT_A_LEN, (uint64_t)a);
    put(M_STATUS_LEN, (uint64_t)uid);
    put(M_STAT_B_LEN, (uint64_t)b);
    return 0;
}

static long describe(uint64_t index)
{
    const struct rights *received = (void *)(work + CMSG);
    if (index >= 5 || index * 4 + 20 > received->size)
        return -22;
    int fd = received->fds[index];
    if (fd < 5)
        return -22;
    long result = fstat_to(fd, work + FD_STAT);
    if (result)
        return result;
    long flags = call(72, fd, 3, 0, 0, 0);
    long cloexec = call(72, fd, 1, 0, 0, 0);
    if (flags < 0 || cloexec < 0)
        return -5;
    put(FD_FLAGS, (uint64_t)flags);
    put(FD_CLOEXEC, (uint64_t)cloexec);
    return 0;
}

static long app_stdio(uint64_t number, uint64_t leader)
{
    const char *const names[] = {"fd/0", "fd/1", "fd/2"};
    const char *const info[] = {"fdinfo/0", "fdinfo/1", "fdinfo/2"};
    if (number >= 3)
        return -22;
    long fd = open_pid(leader);
    if (fd < 0)
        return fd;
    long result = call(262, fd, (long)names[number], (long)(work + APP_STAT), 0, 0);
    if (result == 0) {
        long size = read_proc((int)fd, info[number], APP_INFO, 384);
        if (size <= 0)
            result = -5;
        else {
            put(APP_INFO_SIZE, (uint64_t)size);
            result = call(262, fd, (long)names[number], (long)(work + APP_POST), 0, 0);
        }
    }
    call(3, fd, 0, 0, 0, 0);
    return result;
}

static long forward(uint64_t count, uint64_t size)
{
    const struct rights *received = (void *)(work + CMSG);
    if (count < 2 || count > 5 || size > PACKET || size != (uint64_t)packet_size
        || received->size != count * 4 + 16)
        return -22;
    struct span io = {work + MESSAGE_RAW + 24, size};
    struct rights out = {.size = 16 + 4 * (count + 1), .level = 1, .type = 1, .fds = {3}};
    for (uint64_t i = 0; i < count; ++i)
        out.fds[i + 1] = received->fds[i];
    struct message msg = {.spans = &io, .count = 1, .control = &out,
                          .control_size = (out.size + 7) & ~(size_t)7};
    return call(46, 4, (long)&msg, 0x4040, 0, 0); /* NOSIGNAL | DONTWAIT; never replay */
}

static long effect(void)
{
    uint64_t arg = action[2];
    switch (action[0]) {
    case 1: return call(102, 0, 0, 0, 0, 0);
    case 2: return call(228, 1, (long)(work + CLOCK), 0, 0, 0);
    case 3: return endpoint(arg);
    case 4: return wait_packet(arg);
    case 5: return receive_packet();
    case 6: return canonicalize(arg);
    case 7: return open_proc();
    case 8: return sample(arg);
    case 9: return describe(arg);
    case 10: return app_stdio(arg, action[3]);
    case 11: return forward(arg, action[3]);
    default: return -22;
    }
}

__attribute__((used, noinline)) static int run(void)
{
    unsigned char extra;
    if (read_up_to(0, frame, sizeof(frame)) != sizeof(frame) || frame[1] == 0
        || frame[1] > REQUEST_CAP
        || read_up_to(0, work + REQUEST_RAW + 24, frame[1]) != (long)frame[1]
        || read_up_to(0, &extra, 1) != 0)
        return 64;
    uint32_t result;
    while ((result = ingress_image(frame, sizeof(frame), action, sizeof(action),
                                    work, sizeof(work))) == 16)
        put(8, (uint64_t)effect());
    if ((result != 0 && result != 2) || action[0] != UINT64_C(0x3130524953484948)
        || action[1] != result)
        return 64;
    long written;
    do {
        written = call(1, 1, (long)action, 24, 0, 0);
    } while (written == -4);
    return written == 24 ? (int)result : 74;
}

__asm__(".text\n.global _start\n"
        "_start:\n"
        "cmpq $1,(%rsp)\n"
        "jne 1f\n"
        "andq $-16,%rsp\n"
        "call run\n"
        "mov %eax,%edi\n"
        "jmp 2f\n"
        "1: mov $64,%edi\n"
        "2: mov $60,%eax\n"
        "syscall\n");
