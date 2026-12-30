// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
// One local query on a private, checkpointed, immutable test database.
// HIA implements the protocol. This adapter owns stdio, SQLite and ABI calls.
#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

typedef unsigned char byte;
typedef uint64_t entry(const byte *, uint64_t, byte *, uint64_t, byte *, uint64_t);
extern entry slot_sdk, slot_input, slot_ledger, slot_result, slot_output, slot_frame;

// Minimal declarations of the SQLite public ABI for runtime-only Linux images.
typedef struct sqlite3 sqlite3;
typedef struct sqlite3_stmt sqlite3_stmt;
extern int sqlite3_open_v2(const char *, sqlite3 **, int, const char *);
extern int sqlite3_db_readonly(sqlite3 *, const char *);
extern int sqlite3_prepare_v2(sqlite3 *, const char *, int, sqlite3_stmt **, const char **);
extern int sqlite3_bind_text(sqlite3_stmt *, int, const char *, int, void (*)(void *));
extern int sqlite3_step(sqlite3_stmt *);
extern const byte *sqlite3_column_text(sqlite3_stmt *, int);
extern int sqlite3_column_bytes(sqlite3_stmt *, int);
extern long long sqlite3_column_int64(sqlite3_stmt *, int);
extern int sqlite3_finalize(sqlite3_stmt *);
extern int sqlite3_close(sqlite3 *);
enum { READONLY = 1, URI = 64, NOFOLLOW = 0x01000000, ROW = 100, DONE = 101 };

static byte request[4097], state[4096], row[3800], ledger_work[128];
static byte a[65536], b[65536], arena[33554432], output[16777728];
static const size_t parser_size = 8389120;

static int reject(const char *phase, uint64_t code) {
    fprintf(stderr, "%s %" PRIu64 "\n", phase, code);
    return 2;
}

static void word(byte *to, uint64_t value) {
    memcpy(to, &value, sizeof(value));
}

static uint64_t frame(uint64_t step, const byte *input, uint64_t size, byte *destination) {
    word(state, step);
    return slot_frame(input, size, destination, 65536, state, sizeof(state));
}

// The first word holds the active lease count. The next four hold the byte
// lengths of the four SQLite text fields in the same order as the query.
static int snapshot(const byte *target, int size) {
    static const char sql[] =
        "SELECT s.generation,s.epoch,s.context_id,v.artifact,"
        "(SELECT count(*) FROM leases WHERE slot=s.name AND active=1) "
        "FROM slots s LEFT JOIN versions v ON v.slot=s.name AND v.generation=s.generation "
        "WHERE s.name=?1";
    sqlite3 *db = NULL;
    sqlite3_stmt *stmt = NULL;
    int length = -1;
    if (sqlite3_open_v2("file:state.sqlite3?immutable=1", &db, READONLY|URI|NOFOLLOW, NULL)
        || sqlite3_db_readonly(db, "main") != 1
        || sqlite3_prepare_v2(db, sql, -1, &stmt, NULL)
        || sqlite3_bind_text(stmt, 1, (const char *)target, size, NULL)) goto done;
    int status = sqlite3_step(stmt);
    if (status == DONE) {
        length = 0;
    } else if (status == ROW) {
        size_t at = 40;
        word(row, (uint64_t)sqlite3_column_int64(stmt, 4));
        for (int i = 0; i < 4; ++i) {
            const byte *text = sqlite3_column_text(stmt, i);
            if (!text) goto done;
            int n = sqlite3_column_bytes(stmt, i);
            if (n <= 0 || (size_t)n > sizeof(row) - at) goto done;
            word(row + 8 + i * 8, (uint64_t)n);
            memcpy(row + at, text, (size_t)n);
            at += (size_t)n;
        }
        if (sqlite3_step(stmt) == DONE) length = (int)at;
    }
done:
    if (sqlite3_finalize(stmt)) length = -1;
    if (sqlite3_close(db)) length = -1;
    return length;
}

int main(int argc, char **argv) {
    (void)argv;
    if (argc != 1) return reject("arguments", 0);
    const size_t n = fread(request, 1, sizeof(request), stdin);
    if (!n || n == sizeof(request) || ferror(stdin)) return reject("extent", n);
    uint64_t rc = slot_sdk(request, n, state + 8, 160, arena, 32768);
    if (rc != 160) return reject("sdk", rc);
    const uint64_t args = frame(1, request, n, a);
    if (!args || args > 4096) return reject("projection", args);

    memset(arena, 0, 32768);
    if (frame(2, request, 0, arena) != 72) return reject("input_binding", 0);
    rc = slot_input(a, args, output, parser_size, arena, sizeof(arena));
    if (rc) return reject("input", rc);
    const uint64_t target = frame(3, a, args, b);
    if (!target || target > 192) return reject("target", target);
    const int length = snapshot(b, (int)target);
    if (length < 0) return reject("sqlite", 0);

    const uint64_t packet = frame(4, row, (uint64_t)length, a);
    if (!packet || packet > 4096) return reject("packet", packet);
    const uint64_t receipt = slot_ledger(a, packet, b, sizeof(b), ledger_work, sizeof(ledger_work));
    if (receipt < 64 || receipt > 4096) return reject("ledger", receipt);
    const uint64_t subject = frame(5, b, receipt, a);
    if (!subject || subject > sizeof(a)) return reject("subject", subject);
    memset(arena, 0, sizeof(arena));
    memset(output, 0, sizeof(output));
    rc = slot_result(a, subject, output, sizeof(output), arena, sizeof(arena));
    if (!rc || rc > 4096) return reject("result", rc);

    const uint64_t envelope = frame(6, output, rc, b);
    if (!envelope || envelope > sizeof(b)) return reject("envelope", envelope);
    memset(arena, 0, sizeof(arena));
    memset(output, 0, parser_size);
    if (frame(2, request, 0, arena) != 72) return reject("output_binding", 0);
    rc = slot_output(b, envelope, output, parser_size, arena, sizeof(arena));
    if (rc) return reject("output", rc);
    return fwrite(b, 1, envelope, stdout) == envelope && !fflush(stdout) ? 0 : 3;
}
