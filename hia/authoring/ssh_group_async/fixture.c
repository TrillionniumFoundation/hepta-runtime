/* Copyright 2026 TrillionniumFoundation
 * SPDX-License-Identifier: Apache-2.0
 * Private original-child / epoll observer. The linked unchanged HIA and its
 * assembly boundary perform kill/wait/timer custody. No fixture result is
 * substituted for a runtime syscall receipt.
 */
#define _GNU_SOURCE
#include "bridge.h"
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

extern uint32_t ssh_group_hia(const void *, size_t, void *, size_t, void *, size_t);
enum { MAX_CASES = 64 };
static struct hia_group_async_state states[MAX_CASES], foreign;
static struct hia_group_child children[MAX_CASES];
static uint64_t identifiers[MAX_CASES];
static int journal;

static uint64_t value(const void *p, size_t offset) {
    uint64_t result;
    memcpy(&result, (const unsigned char *)p + offset, 8);
    return result;
}
static void write_all(int fd, const void *p, size_t size) {
    const unsigned char *bytes = p;
    while (size) {
        ssize_t n = write(fd, bytes, size);
        if (n < 0 && errno == EINTR) continue;
        assert(n > 0 && (size_t)n <= size);
        bytes += n; size -= (size_t)n;
    }
}
static void read_all(int fd, void *p, size_t size) {
    unsigned char *bytes = p;
    while (size) {
        ssize_t n = read(fd, bytes, size);
        if (n < 0 && errno == EINTR) continue;
        assert(n > 0 && (size_t)n <= size);
        bytes += n; size -= (size_t)n;
    }
}
static void observe(void *opaque, const void *p, size_t size) {
    uint64_t prefix[2] = {*(uint64_t *)opaque, size};
    assert(size == 1152 && !memcmp(p, "HGAJ0001", 8));
    write_all(journal, prefix, sizeof(prefix)); write_all(journal, p, size);
}
static uint64_t now_ns(void) {
    struct timespec t;
    assert(clock_gettime(CLOCK_MONOTONIC, &t) == 0);
    return (uint64_t)t.tv_sec * 1000000000 + (uint64_t)t.tv_nsec;
}
static void request(uint64_t out[16], unsigned index, int restart) {
    memset(out, 0, 128); memcpy(out, "HSGCQ001", 8);
    out[1] = (uint64_t)restart; out[2] = children[index].generation;
    out[3] = 0xC001; out[4] = (uint64_t)&children[index]; out[5] = children[index].pid;
    out[6] = 1;
    if (!restart) { out[7] = children[index].reaped; out[14] = children[index].raw_status; }
    uint64_t now = now_ns(); out[12] = now / 1000000000; out[13] = now % 1000000000;
}
static pid_t original(unsigned index, int immediate) {
    int receipt[2]; assert(pipe2(receipt, O_CLOEXEC) == 0);
    pid_t controller = getpid();
    pid_t pid = fork(); assert(pid >= 0);
    if (pid == 0) {
        close(receipt[0]);
        assert(prctl(PR_SET_PDEATHSIG, SIGKILL) == 0 && getppid() == controller);
        assert(setpgid(0, 0) == 0);
        pid_t self = getpid(); assert(getpgrp() == self);
        struct sched_param param = {0};
        assert(sched_setscheduler(0, SCHED_IDLE, &param) == 0);
        uint64_t marker[2] = {(uint64_t)self, (uint64_t)getpgrp()};
        write_all(receipt[1], marker, sizeof(marker)); close(receipt[1]);
        if (immediate) _exit(7);
        for (;;) pause();
    }
    close(receipt[1]); uint64_t marker[2]; read_all(receipt[0], marker, sizeof(marker)); close(receipt[0]);
    assert(marker[0] == (uint64_t)pid && marker[1] == (uint64_t)pid);
    children[index] = (struct hia_group_child){.pid=(uint64_t)pid,.self=(uint64_t)&children[index],
        .owner=0xC002,.pgid=(uint64_t)pid,.stderr_fd=UINT64_MAX,.pidfd=UINT64_MAX,.generation=index+1};
    identifiers[index] = index;
    return pid;
}
static intptr_t start(unsigned index) {
    uint64_t input[16]; request(input, index, 0);
    struct hia_group_observer observer = {.call=observe,.opaque=&identifiers[index]};
    return ssh_group_async_start(&states[index], sizeof(states[index]), &children[index], input,
                                (void *)ssh_group_hia, &observer);
}
static void distinct_owner_refused(unsigned index) {
    uint64_t input[16]; request(input, index, 0);
    unsigned char before[sizeof(foreign)]; memcpy(before, &foreign, sizeof(foreign));
    struct hia_group_child saved = children[index];
    assert(ssh_group_async_start(&foreign, sizeof(foreign), &children[index], input,
                                (void *)ssh_group_hia, NULL) == -EBUSY);
    assert(!memcmp(before, &foreign, sizeof(foreign)) && !memcmp(&saved, &children[index], sizeof(saved)));
}
static void run_parallel(unsigned count, int exhaust_timer, int require_timer, const char *mode) {
    cpu_set_t permitted, selected;
    assert(sched_getaffinity(0, sizeof(permitted), &permitted) == 0);
    CPU_ZERO(&selected);
    for (int cpu=0; cpu<CPU_SETSIZE; ++cpu) if (CPU_ISSET(cpu, &permitted)) { CPU_SET(cpu, &selected); break; }
    assert(sched_setaffinity(0, sizeof(selected), &selected) == 0);
    for (unsigned i=0; i<count; ++i) original(i, 0);
    intptr_t statuses[MAX_CASES]; int watched[MAX_CASES] = {0};
    uint64_t first_deadline[MAX_CASES][2];
    for (unsigned i=0; i<count; ++i) {
        assert((statuses[i] = start(i)) == 2);
        first_deadline[i][0] = value(states[i].bytes, 256+72);
        first_deadline[i][1] = value(states[i].bytes, 256+80);
    }
    distinct_owner_refused(0);
    unsigned char snapshot[2048]; memcpy(snapshot, &states[0], sizeof(snapshot));
    assert(ssh_group_async_step(&states[0], sizeof(states[0]), &children[1]) == -EINVAL);
    assert(!memcmp(snapshot, &states[0], sizeof(snapshot)));
    int ep = epoll_create1(EPOLL_CLOEXEC); assert(ep >= 0);
    struct rlimit original_limit;
    assert(getrlimit(RLIMIT_NOFILE, &original_limit) == 0);
    if (exhaust_timer) {
        struct rlimit limited = original_limit; limited.rlim_cur = 0;
        assert(setrlimit(RLIMIT_NOFILE, &limited) == 0);
    }
    unsigned live = count, rounds = 0, actual_timer_waits = 0, timer_failures = 0, premature_reads = 0;
    uint64_t until = now_ns() + 8000000000;
    while (live) {
        int runnable = 0;
        for (unsigned i=0; i<count; ++i) {
            if (statuses[i] == 0 || statuses[i] == 1) continue;
            assert(statuses[i] == 2);
            statuses[i] = ssh_group_async_step(&states[i], sizeof(states[i]), &children[i]);
            assert(statuses[i] >= 0 && statuses[i] <= 2);
            struct hia_group_async_view view;
            assert(ssh_group_async_view(&states[i], sizeof(states[i]), &children[i], &view) == statuses[i]);
            assert(!memcmp(&view, "HSGAP001", 8) && view.child == (uint64_t)&children[i]);
            assert(view.generation == i+1 && view.state == (uint64_t)&states[i]);
            assert(first_deadline[i][0] == value(states[i].bytes, 256+72));
            assert(first_deadline[i][1] == value(states[i].bytes, 256+80));
            if (statuses[i] == 0) {
                if (value(view.original_hia_output, 8) != 0) {
                    assert(exhaust_timer && timer_failures == 0);
                    assert(value(view.original_hia_output, 48) == 4);
                    assert(value(view.original_hia_output, 144) == EMFILE && children[i].reaped == 0);
                    assert(value(states[i].bytes,112) == 0 && value(states[i].bytes,120) == 0);
                    ++timer_failures;
                    distinct_owner_refused(i);
                    assert(setrlimit(RLIMIT_NOFILE, &original_limit) == 0);
                    uint64_t again[16]; request(again,i,1);
                    statuses[i] = ssh_group_async_restart(&states[i],sizeof(states[i]),&children[i],again);
                    assert(statuses[i] == 2);
                    assert(first_deadline[i][0] == value(states[i].bytes, 256+72));
                    assert(first_deadline[i][1] == value(states[i].bytes, 256+80));
                    runnable = 1;
                    continue;
                }
                --live;
                assert(children[i].reaped == 1 && view.timer_fd == UINT64_MAX);
                assert(!memcmp(view.original_hia_output, "HSGCR001", 8));
                assert(value(view.original_hia_output, 8) == 0 && value(view.original_hia_output, 48) == 0);
                int status; errno = 0;
                assert(waitpid((pid_t)children[i].pid, &status, WNOHANG) == -1 && errno == ECHILD);
            } else if (statuses[i] == 1) {
                assert(view.timer_fd <= INT32_MAX && value(states[i].bytes, 968) == 1);
                if (!watched[i]) {
                    uint64_t serial = value(states[i].bytes, 952);
                    unsigned char hia_before[416];
                    memcpy(hia_before, states[i].bytes+256, sizeof(hia_before));
                    intptr_t premature = ssh_group_async_step(&states[i],sizeof(states[i]),&children[i]);
                    assert(premature == 1 || premature == 2);
                    if (premature == 1) {
                        ++premature_reads;
                        assert(value(states[i].bytes,952) == serial);
                        assert(!memcmp(hia_before,states[i].bytes+256,sizeof(hia_before)));
                    } else {
                        assert(value(states[i].bytes,952) == serial+1);
                        statuses[i] = 2; runnable = 1;
                        continue;
                    }
                    struct epoll_event event = {.events=EPOLLIN,.data.u64=i};
                    assert(epoll_ctl(ep, EPOLL_CTL_ADD, (int)view.timer_fd, &event) == 0);
                    watched[i] = 1; ++actual_timer_waits;
                }
            } else runnable = 1;
        }
        ++rounds;
        assert(now_ns() < until);
        if (live && !runnable) {
            struct epoll_event events[MAX_CASES];
            int ready = epoll_wait(ep, events, MAX_CASES, 1000);
            if (ready < 0 && errno == EINTR) continue;
            assert(ready > 0);
            for (int i=0; i<ready; ++i) {
                unsigned index=(unsigned)events[i].data.u64;
                assert(index < count && statuses[index] == 1);
                statuses[index] = 2;
            }
        }
    }
    if (exhaust_timer) assert(setrlimit(RLIMIT_NOFILE, &original_limit) == 0);
    assert(close(ep) == 0);
    assert(!exhaust_timer || timer_failures == 1);
    assert(!require_timer || (actual_timer_waits > 0 && premature_reads > 0));
    distinct_owner_refused(0);
    printf("{\"mode\":\"%s\",\"original_children\":%u,\"timer_owners\":%u,\"timer_create_failures\":%u,\"premature_reads_without_receipt\":%u,\"rounds\":%u,\"requests\":[",mode,count,actual_timer_waits,timer_failures,premature_reads,rounds);
    for (unsigned i=0; i<count; ++i) {
        assert(value(states[i].bytes,96) >= 1 && value(states[i].bytes,96) <= 1+timer_failures && value(states[i].bytes,104) >= 1);
        assert(value(states[i].bytes,120) == (value(states[i].bytes,112) != 0));
        assert(children[i].group_owner == (uint64_t)&states[i]);
        printf("%s{\"pid\":%llu,\"kill\":%llu,\"wait\":%llu,\"timer\":%llu,\"close\":%llu,\"expirations\":%llu,\"calls\":%llu,\"deadline\":[%llu,%llu]}",
            i ? "," : "",(unsigned long long)children[i].pid,
            (unsigned long long)value(states[i].bytes,96),(unsigned long long)value(states[i].bytes,104),
            (unsigned long long)value(states[i].bytes,112),(unsigned long long)value(states[i].bytes,120),
            (unsigned long long)value(states[i].bytes,184),(unsigned long long)value(states[i].bytes,952),
            (unsigned long long)first_deadline[i][0],(unsigned long long)first_deadline[i][1]);
    }
    puts("]}");
}
static void run_reaped(void) {
    pid_t pid=original(0,1); int status=0;
    assert(waitpid(pid,&status,0) == pid && WIFEXITED(status) && WEXITSTATUS(status)==7);
    children[0].reaped=1; children[0].raw_status=(uint64_t)status;
    intptr_t code=start(0);
    assert(code == 0 && value(states[0].bytes,96)==0 && value(states[0].bytes,104)==0);
    assert(value(states[0].bytes,512+104)==(uint64_t)status);
    distinct_owner_refused(0);
    printf("{\"mode\":\"%s\",\"original_children\":1,\"pid\":%d,\"fixture_original_wait_before_adapter\":true,\"native_claims_reaped\":%llu,\"calls\":%llu,\"kill\":%llu,\"wait\":%llu,\"reason\":%llu}\n",
        "already-reaped",pid,(unsigned long long)children[0].reaped,
        (unsigned long long)value(states[0].bytes,952),(unsigned long long)value(states[0].bytes,96),
        (unsigned long long)value(states[0].bytes,104),(unsigned long long)value(states[0].bytes,512+48));
}
int main(int argc, char **argv) {
    assert(argc==3);
    assert(sizeof(struct hia_group_child)==96 && sizeof(struct hia_group_async_state)==2048);
    assert(sizeof(struct hia_group_async_view)==224);
    journal=open(argv[1],O_WRONLY|O_CREAT|O_EXCL|O_CLOEXEC,0600); assert(journal>=0);
    if (!strcmp(argv[2],"parallel")) run_parallel(32,0,1,"parallel");
    else if (!strcmp(argv[2],"timer-resource-error")) run_parallel(32,1,0,"timer-resource-error");
    else if (!strcmp(argv[2],"trace")) run_parallel(4,0,0,"trace");
    else if (!strcmp(argv[2],"already-reaped")) run_reaped();
    else return 64;
    assert(close(journal)==0);
    return 0;
}
