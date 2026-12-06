// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
// Mechanical retained-work executor. Its decisions concern allocation, thread
// scheduling and private framing only; admission/cancellation/acceptance is HIA.
#include "pool_validation_native_bridge.h"
#include "pool_core_native_threads.h"

#define INVALID UINT64_C(0xffffffff)
#define GROW UINT64_C(0xffffffd0)
#define FX_STOP UINT64_C(1)
#define FX_IDLE UINT64_C(2)
#define FX_UNLINK UINT64_C(4)
#define FX_ENQUEUE UINT64_C(8)
#define FX_WAKE UINT64_C(16)

struct mapping { unsigned char *base, *data; size_t mapped; uint64_t capacity; };
struct ticket {
    struct ticket *registry_next, *queue_next;
    struct runtime_pool_validation_native_owner *owner;
    struct runtime_pool_validation_native_work callbacks;
    struct mapping state, output;
    struct runtime_pool_validation_native_call call;
    uint64_t references;
    bool listed;
};
struct worker { struct worker *next; pthread_t thread; struct runtime_pool_validation_native_owner *owner; };
struct runtime_pool_validation_native_owner {
    pthread_mutex_t mutex;
    pthread_cond_t changed, available;
    _Atomic uint64_t *stop;
    unsigned char state[64];
    hia_pool_image image;
    uint64_t generation, worker_limit, workers_alive, workers_idle;
    struct ticket *tickets, *first, *last;
    struct worker *workers;
    int wake;
    bool closing;
};
/* Sequence is borrowed from the one explicit private process capability. */


#define POOL_VALIDATION_SERIAL_MAGIC UINT64_C(0x314c5253564f5048)
int pool_validation_native_serial_valid(const struct pool_validation_native_serial *s) {
    return s != NULL && (uintptr_t)s % 8 == 0 && s->self == (uint64_t)(uintptr_t)s &&
        s->magic == POOL_VALIDATION_SERIAL_MAGIC && s->reserved == 0 &&
        atomic_load_explicit(&s->next,memory_order_relaxed) != 0;
}
uint64_t pool_validation_native_serial_init(struct pool_validation_native_serial *s) {
    if(s==NULL || (uintptr_t)s%8)return UINT64_C(0xffffffff);
    if(pool_validation_native_serial_valid(s))return 0;
    if(s->self || s->magic || s->reserved || atomic_load_explicit(&s->next,memory_order_relaxed))return UINT64_C(0xffffffff);
    s->self=(uint64_t)(uintptr_t)s;s->magic=POOL_VALIDATION_SERIAL_MAGIC;
    atomic_init(&s->next,1);return 0;
}
int runtime_pool_validation_native_error_copy(struct runtime_pool_validation_native_error *e,
    uint64_t status,const void *bytes,uint64_t extent) {
    if(e==NULL || e->bytes || e->extent || e->status || status>2 ||
        (extent && bytes==NULL) || (!status && extent))return EINVAL;
    if(extent){e->bytes=malloc(extent);if(e->bytes==NULL)return ENOMEM;memcpy(e->bytes,bytes,extent);}
    e->status=status;e->extent=extent;return 0;
}

static uint64_t word(const void *p) { uint64_t n; memcpy(&n, p, 8); return n; }
static void mapping_drop(struct mapping *p) { pc_map_drop((struct pool_map *)p); }
static int mapping_grow(struct mapping *p, uint64_t need) {
    long rc=pc_map_grow((struct pool_map *)p,need,UINT32_MAX); return rc == 0 ? 0 : (int)-rc;
}
void runtime_pool_validation_native_event_free(struct runtime_pool_validation_native_event *event) {
    if (event != NULL) { free(event->bytes); memset(event, 0, sizeof(*event)); }
}
static void ticket_release(struct ticket *ticket) {
    if (--ticket->references != 0) return;
    if (ticket->callbacks.release_context != NULL)
        ticket->callbacks.release_context(ticket->callbacks.context);
    mapping_drop(&ticket->state); mapping_drop(&ticket->output); free(ticket);
}
static void unlink_ticket(struct ticket *ticket) {
    struct runtime_pool_validation_native_owner *owner = ticket->owner;
    if (!ticket->listed) return;
    struct ticket **at = &owner->tickets;
    while (*at != NULL && *at != ticket) at = &(*at)->registry_next;
    if (*at == ticket) { *at = ticket->registry_next; ticket->listed = false; ticket_release(ticket); }
}
static __attribute__((noinline)) struct ticket *lookup(struct runtime_pool_validation_native_owner *owner, struct runtime_pool_validation_native_handle handle) {
    if (handle.generation != owner->generation || handle.ticket == 0) return NULL;
    for (struct ticket *t = owner->tickets; t != NULL; t = t->registry_next)
        if (t->call.handle.ticket == handle.ticket) return t;
    return NULL;
}
static int clock_words(uint64_t *low,uint64_t *high) {
    long rc=pc_clock(low,high); return rc == 0 ? 0 : (int)-rc;
}
static void signal_effects(struct runtime_pool_validation_native_owner *owner, uint64_t effects) {
    if ((effects & FX_STOP) != 0) atomic_store_explicit(owner->stop, 1, memory_order_release);
    if ((effects & (FX_IDLE | FX_WAKE | FX_STOP)) != 0) {
        (void)pthread_cond_broadcast(&owner->changed);
        uint64_t one = 1;
        ssize_t ignored = write(owner->wake, &one, sizeof(one));
        (void)ignored;
    }
}
/* Caller holds mutex and a physical ticket reference. The first 64 bytes move
 * from/to this one actual owner; the rest stays with this exact retained ticket.
 * No caller-provided workspace or stop pointer is accepted by the public API. */
static int transition(struct ticket *ticket, uint64_t op, uint64_t child_status,
                      const unsigned char *body, uint64_t size,
                      struct runtime_pool_validation_native_event *event) {
    struct runtime_pool_validation_native_owner *owner = ticket->owner;
    if (size > UINT32_MAX - 1024 || child_status > 2 || (size != 0 && body == NULL)) return EINVAL;
    struct mapping input = {0};
    int code = mapping_grow(&input, 128 + size);
    if (code != 0) return code;
    uint64_t now_low = 0, now_high = 0;
    code = clock_words(&now_low, &now_high);
    if (code != 0) { mapping_drop(&input); return code; }
    uint64_t frame[16] = {word("HPOVQ001"), op, owner->generation,
        ticket->call.handle.ticket, now_low, now_high,
        atomic_load_explicit(owner->stop, memory_order_acquire), (uint64_t)pc_syscall(186,0,0,0,0,0,0),
        op == 1 ? ticket->call.deadline_low : 0, op == 1 ? ticket->call.deadline_high : 0,
        child_status, 0, size, 0, (uint64_t)(uintptr_t)owner->stop, 0};
    memcpy(input.data, frame, sizeof(frame));
    if (size != 0) memcpy(input.data + 128, body, (size_t)size);
    long readonly_code=pc_map_readonly((struct pool_map *)&input);
    if(readonly_code!=0){mapping_drop(&input);return (int)-readonly_code;}
    memcpy(ticket->state.data, owner->state, 64);
    for (;;) {
        /* Allocate delivery storage before HIA can mutate retained state. */
        unsigned char *copy = malloc((size_t)ticket->output.capacity);
        if (copy == NULL) { code = ENOMEM; break; }
        uint64_t result = owner->image(input.data, input.capacity, ticket->output.data,
            ticket->output.capacity, ticket->state.data, ticket->state.capacity);
        if (result == GROW) {
            free(copy);
            const unsigned char *out = ticket->output.data;
            if (ticket->output.capacity < 32 || word(out) != word("HGRWS002") || word(out + 24) != 0) {
                code = EPROTO; break;
            }
            uint64_t kind = word(out + 8), need = word(out + 16);
            if (kind == 1) code = mapping_grow(&ticket->state, need);
            else if (kind == 2) code = mapping_grow(&ticket->output, need);
            else code = EPROTO;
            if (code != 0) break;
            continue;
        }
        if (result < 96 || result > ticket->output.capacity || result >= INVALID) { free(copy); code = EPROTO; break; }
        const unsigned char *out = ticket->output.data;
        uint64_t effects = word(out + 24);
        if (word(out) != word("HPOVR001") || word(out + 8) != op || word(out + 48) != result - 96
            || word(out + 88) != owner->generation || (effects & ~UINT64_C(31)) != 0) { free(copy); code = EPROTO; break; }
        memcpy(copy, out, (size_t)result);
        memcpy(owner->state, ticket->state.data, 64);
        event->bytes = copy; event->extent = result;
        signal_effects(owner, effects);
        if ((effects & FX_UNLINK) != 0) unlink_ticket(ticket);
        code = 0; break;
    }
    mapping_drop(&input);
    return code;
}
static int temporary(struct runtime_pool_validation_native_owner *owner, uint64_t op,
                     struct runtime_pool_validation_native_event *event) {
    struct ticket temp = {.owner = owner, .references = 1};
    int code = mapping_grow(&temp.state, 512);
    if (code == 0) code = mapping_grow(&temp.output, 512);
    if (code == 0) code = transition(&temp, op, 0, NULL, 0, event);
    mapping_drop(&temp.state); mapping_drop(&temp.output); return code;
}
static int child_call(struct ticket *ticket, runtime_pool_validation_native_check check,
                      struct runtime_pool_validation_native_error *error) {
    int result = check(ticket->callbacks.context, &ticket->call, error);
    if (result == 0 && error->status <= 2 && (error->extent == 0 || error->bytes != NULL)
        && (error->status != 0 || error->extent == 0)) return 0;
    free(error->bytes); memset(error, 0, sizeof(*error));
    static const char text[] = "native validation executor returned an invalid child result";
    error->bytes = malloc(sizeof(text) - 1);
    if (error->bytes == NULL) return ENOMEM;
    memcpy(error->bytes, text, sizeof(text) - 1);
    error->extent = sizeof(text) - 1; error->status = 2; return 0;
}
struct running_cleanup { struct worker *worker; struct ticket *ticket; bool locked; };
static int ensure_worker(struct runtime_pool_validation_native_owner *owner);
static void abandoned_worker(void *raw) {
    volatile struct running_cleanup *cleanup = raw;
    struct runtime_pool_validation_native_owner *owner = cleanup->worker->owner;
    if (!cleanup->locked) (void)pthread_mutex_lock(&owner->mutex);
    if (cleanup->ticket != NULL) {
        static const unsigned char message[] = "blocking validation thread terminated without a result";
        struct runtime_pool_validation_native_event event = {0};
        (void)transition(cleanup->ticket, 3, 2, message, sizeof(message) - 1, &event);
        runtime_pool_validation_native_event_free(&event);
        ticket_release(cleanup->ticket);
    }
    --owner->workers_alive;
    if (owner->first != NULL) (void)ensure_worker(owner);
    (void)pthread_cond_broadcast(&owner->changed);
    (void)pthread_mutex_unlock(&owner->mutex);
}
static void *worker_loop(void *raw) {
    struct worker *worker = raw;
    struct runtime_pool_validation_native_owner *owner = worker->owner;
    volatile struct running_cleanup cleanup = {.worker = worker};
    pthread_cleanup_push(abandoned_worker, (void *)&cleanup);
    (void)pthread_mutex_lock(&owner->mutex); cleanup.locked = true;
    for (;;) {
        while (owner->first == NULL && !owner->closing) {
            ++owner->workers_idle;
            (void)pthread_cond_wait(&owner->available, &owner->mutex);
            --owner->workers_idle;
        }
        if (owner->first == NULL && owner->closing) break;
        struct ticket *ticket = owner->first;
        owner->first = ticket->queue_next;
        if (owner->first == NULL) owner->last = NULL;
        ticket->queue_next = NULL;
        cleanup.ticket = ticket;
        struct runtime_pool_validation_native_event event = {0};
        int code = transition(ticket, 2, 0, NULL, 0, &event);
        bool run = code == 0 && word(event.bytes + 16) == 3;
        runtime_pool_validation_native_event_free(&event);
        if (run) {
            struct runtime_pool_validation_native_error error = {0};
            cleanup.locked = false; (void)pthread_mutex_unlock(&owner->mutex);
            code = child_call(ticket, ticket->callbacks.worker_full, &error);
            (void)pthread_mutex_lock(&owner->mutex); cleanup.locked = true;
            if (code == 0) code = transition(ticket, 3, error.status, error.bytes, error.extent, &event);
            free(error.bytes); runtime_pool_validation_native_event_free(&event);
        }
        /* A framing/allocation fault is not a fabricated successful completion.
         * Retained HIA state remains for diagnosis; the component reports errors
         * rather than releasing work whose authority result was never accepted. */
        (void)code;
        cleanup.ticket = NULL;
        ticket_release(ticket);
    }
    --owner->workers_alive;
    (void)pthread_cond_broadcast(&owner->changed);
    cleanup.locked = false; (void)pthread_mutex_unlock(&owner->mutex);
    pthread_cleanup_pop(0);
    return NULL;
}
static int ensure_worker(struct runtime_pool_validation_native_owner *owner) {
    if (owner->workers_idle != 0 || owner->workers_alive >= owner->worker_limit) return 0;
    struct worker *worker = calloc(1, sizeof(*worker));
    if (worker == NULL) return ENOMEM;
    worker->owner = owner;
    int code = pthread_create(&worker->thread, NULL, worker_loop, worker);
    if (code != 0) { free(worker); return code; }
    worker->next = owner->workers; owner->workers = worker;
    ++owner->workers_alive; return 0;
}
static struct runtime_pool_validation_native_owner *create(hia_pool_image image, uint64_t threads, _Atomic uint64_t *stop, struct pool_validation_native_serial *serial) {
    if (image == NULL || threads == 0 || threads > 512 || stop == NULL || (uintptr_t)stop % 8 ||
        atomic_load_explicit(stop,memory_order_acquire)>1 || !pool_validation_native_serial_valid(serial)) return NULL;
    uint64_t generation = atomic_load_explicit(&serial->next, memory_order_relaxed);
    for (;;) {
        if (generation == 0 || generation == UINT64_MAX) { return NULL; }
        if (atomic_compare_exchange_weak_explicit(&serial->next, &generation, generation + 1,
                memory_order_relaxed, memory_order_relaxed)) break;
    }
    struct runtime_pool_validation_native_owner *owner = calloc(1, sizeof(*owner));
    if (owner == NULL) return NULL;
    owner->stop = stop; owner->image = image; owner->generation = generation; owner->worker_limit = threads;
    int code = pthread_mutex_init(&owner->mutex, NULL);
    if (code != 0) { free(owner); /* raw mutex initialization failed */ return NULL; }
    pthread_condattr_t attributes;
    code = pthread_condattr_init(&attributes);
    if (code != 0) goto fail_mutex;
    code = pthread_condattr_setclock(&attributes, CLOCK_MONOTONIC);
    if (code != 0) { (void)pthread_condattr_destroy(&attributes); goto fail_mutex; }
    code = pthread_cond_init(&owner->changed, &attributes);
    (void)pthread_condattr_destroy(&attributes);
    if (code != 0) goto fail_mutex;
    code = pthread_cond_init(&owner->available, NULL);
    if (code != 0) goto fail_changed;
    owner->wake = eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK);
    if (owner->wake < 0) { code = -owner->wake; goto fail_available; }
    struct runtime_pool_validation_native_event event = {0};
    code = temporary(owner, 0, &event);
    runtime_pool_validation_native_event_free(&event);
    if (code == 0) return owner;
    (void)close(owner->wake);
fail_available:
    (void)pthread_cond_destroy(&owner->available);
fail_changed:
    (void)pthread_cond_destroy(&owner->changed);
fail_mutex:
    (void)pthread_mutex_destroy(&owner->mutex); free(owner); /* raw constructor resource failure */ return NULL;
}
struct runtime_pool_validation_native_owner *runtime_pool_validation_native_create(hia_pool_image image, _Atomic uint64_t *stop, struct pool_validation_native_serial *serial) { return create(image, 512, stop, serial); }
#ifdef HIA_POOL_VALIDATION_NATIVE_TEST
struct runtime_pool_validation_native_owner *runtime_pool_validation_native_create_with_threads(hia_pool_image image, uint64_t n, _Atomic uint64_t *stop, struct pool_validation_native_serial *serial) { return create(image, n, stop, serial); }
int runtime_pool_validation_native_test_exit_check(void *context, const struct runtime_pool_validation_native_call *call,
                                      struct runtime_pool_validation_native_error *error) {
    (void)context; (void)call;
    /* Test-only explicit executor failure, not a foreign unwind on raw TLS. */
    static const unsigned char message[]="blocking validation thread terminated without a result";
    error->bytes=malloc(sizeof(message)-1);if(error->bytes==NULL)return ENOMEM;
    memcpy(error->bytes,message,sizeof(message)-1);error->extent=sizeof(message)-1;error->status=2;return 0;
}
#endif
int runtime_pool_validation_native_destroy(struct runtime_pool_validation_native_owner *owner) {
    if (owner == NULL) return EINVAL;
    (void)pthread_mutex_lock(&owner->mutex);
    struct runtime_pool_validation_native_event event = {0};
    int code = temporary(owner, 11, &event);
    if (code == 0 && (word(event.bytes + 16) != 0 || owner->tickets != NULL || owner->first != NULL)) code = EBUSY;
    runtime_pool_validation_native_event_free(&event);
    if (code != 0) { (void)pthread_mutex_unlock(&owner->mutex); return code; }
    owner->closing = true; (void)pthread_cond_broadcast(&owner->available);
    (void)pthread_mutex_unlock(&owner->mutex);
    struct worker *worker = owner->workers;
    while (worker != NULL) {
        (void)pn_thread_join(&worker->thread, NULL);
        struct worker *next = worker->next; free(worker); worker = next;
    }
    (void)close(owner->wake); (void)pthread_cond_destroy(&owner->available);
    (void)pthread_cond_destroy(&owner->changed); (void)pthread_mutex_destroy(&owner->mutex);
    free(owner); return 0;
}
int runtime_pool_validation_native_submit(struct runtime_pool_validation_native_owner *owner,
    const struct runtime_pool_validation_native_work *work, uint64_t low, uint64_t high,
    struct runtime_pool_validation_native_handle *handle, struct runtime_pool_validation_native_event *event) {
    if (owner == NULL || work == NULL || handle == NULL || event == NULL || work->worker_full == NULL
        || work->owner_full == NULL || work->owner_boundary == NULL) return EINVAL;
    memset(event, 0, sizeof(*event)); memset(handle, 0, sizeof(*handle));
    struct ticket *ticket = calloc(1, sizeof(*ticket));
    if (ticket == NULL) return ENOMEM;
    ticket->owner = owner; ticket->references = 1;
    int code = mapping_grow(&ticket->state, 512);
    if (code == 0) code = mapping_grow(&ticket->output, 512);
    if (code != 0) { ticket_release(ticket); return code; }
    ticket->call.stop = owner->stop;
    ticket->call.deadline_low = low; ticket->call.deadline_high = high;
    ticket->call.handle.generation = owner->generation;
    (void)pthread_mutex_lock(&owner->mutex);
    if (owner->closing) code = ESHUTDOWN;
    else code = transition(ticket, 1, 0, NULL, 0, event);
    if (code == 0) {
        ticket->callbacks = *work;
        ticket->call.handle.ticket = word(event->bytes + 32);
        *handle = ticket->call.handle;
        if ((word(event->bytes + 24) & FX_ENQUEUE) != 0) {
            ticket->registry_next = owner->tickets; owner->tickets = ticket; ticket->listed = true;
            ++ticket->references; /* original queued/running closure */
            code = ensure_worker(owner);
            if (code == 0) {
                if (owner->last != NULL) owner->last->queue_next = ticket; else owner->first = ticket;
                owner->last = ticket; (void)pthread_cond_signal(&owner->available);
            } else {
                runtime_pool_validation_native_event_free(event);
                static const unsigned char error[] = "blocking validation worker could not be created";
                code = transition(ticket, 13, 2, error, sizeof(error)-1, event);
                ticket_release(ticket);
            }
            /* The registry reference belongs to the native ticket until UNLINK. */
            ticket = NULL;
        }
    }
    if (ticket != NULL) ticket_release(ticket);
    (void)pthread_mutex_unlock(&owner->mutex); return code;
}
static int ticket_operation(struct runtime_pool_validation_native_owner *owner, struct runtime_pool_validation_native_handle handle,
                            uint64_t op, struct runtime_pool_validation_native_event *event) {
    if (owner == NULL || event == NULL) return EINVAL;
    memset(event, 0, sizeof(*event));
    (void)pthread_mutex_lock(&owner->mutex);
    struct ticket *ticket = lookup(owner, handle);
    int code = ENOENT;
    if (ticket != NULL) {
        ++ticket->references;
        code = transition(ticket, op, 0, NULL, 0, event);
        ticket_release(ticket);
    }
    (void)pthread_mutex_unlock(&owner->mutex); return code;
}
int runtime_pool_validation_native_poll(struct runtime_pool_validation_native_owner *o, struct runtime_pool_validation_native_handle h,
                             struct runtime_pool_validation_native_event *e) { return ticket_operation(o, h, 5, e); }
int runtime_pool_validation_native_drop(struct runtime_pool_validation_native_owner *o, struct runtime_pool_validation_native_handle h,
                             struct runtime_pool_validation_native_event *e) { return ticket_operation(o, h, 4, e); }
int runtime_pool_validation_native_check_current(struct runtime_pool_validation_native_owner *o, struct runtime_pool_validation_native_handle h,
                                      struct runtime_pool_validation_native_event *e) { return ticket_operation(o, h, 18, e); }
int runtime_pool_validation_native_wait(struct runtime_pool_validation_native_owner *owner, struct runtime_pool_validation_native_handle handle,
                             struct runtime_pool_validation_native_event *event) {
    if (owner == NULL || event == NULL) return EINVAL;
    memset(event, 0, sizeof(*event));
    (void)pthread_mutex_lock(&owner->mutex);
    int code = 0;
    for (;;) {
        struct ticket *ticket = lookup(owner, handle);
        if (ticket == NULL) { code = ENOENT; break; }
        ++ticket->references;
        code = transition(ticket, 5, 0, NULL, 0, event);
        ticket_release(ticket);
        if (code != 0 || word(event->bytes + 16) != 2) break;
        uint64_t low = word(event->bytes + 72), high = word(event->bytes + 80);
        runtime_pool_validation_native_event_free(event);
        if (high == 0) {
            struct timespec until = {.tv_sec = (time_t)(low / 1000000000), .tv_nsec = (long)(low % 1000000000)};
            (void)pthread_cond_timedwait(&owner->changed, &owner->mutex, &until);
        } else (void)pthread_cond_wait(&owner->changed, &owner->mutex);
    }
    (void)pthread_mutex_unlock(&owner->mutex); return code;
}
struct owner_cleanup { struct ticket *ticket; uint64_t operation; };
static void abandoned_owner(void *raw) {
    volatile struct owner_cleanup *cleanup = raw;
    struct ticket *ticket = cleanup->ticket;
    struct runtime_pool_validation_native_owner *owner = ticket->owner;
    (void)pthread_mutex_lock(&owner->mutex);
    static const unsigned char text[] = "owner validation thread terminated without a result";
    struct runtime_pool_validation_native_event event = {0};
    (void)transition(ticket, cleanup->operation, 2, text, sizeof(text)-1, &event);
    runtime_pool_validation_native_event_free(&event); ticket_release(ticket);
    (void)pthread_mutex_unlock(&owner->mutex);
}
static int finish(struct runtime_pool_validation_native_owner *owner, struct runtime_pool_validation_native_handle handle,
                  uint64_t core, struct runtime_pool_validation_native_event *event) {
    if (owner == NULL || event == NULL || core > 1) return EINVAL;
    memset(event, 0, sizeof(*event));
    (void)pthread_mutex_lock(&owner->mutex);
    struct ticket *ticket = lookup(owner, handle);
    if (ticket == NULL) { (void)pthread_mutex_unlock(&owner->mutex); return ENOENT; }
    ++ticket->references;
    int code = transition(ticket, core != 0 ? 14 : 6, 0, NULL, 0, event);
    volatile struct owner_cleanup cleanup = {.ticket = ticket, .operation = core != 0 ? 15 : 7};
    (void)pthread_mutex_unlock(&owner->mutex);
    pthread_cleanup_push(abandoned_owner, (void *)&cleanup);
    while (code == 0) {
        uint64_t status = word(event->bytes + 16);
        if (status != 4 && status != 5 && status != 6) break;
        runtime_pool_validation_native_event_free(event);
        struct runtime_pool_validation_native_error error = {0};
        if (status == 4) {
            cleanup.operation = core != 0 ? 15 : 7;
            code = child_call(ticket, ticket->callbacks.owner_full, &error);
        } else if (status == 5) {
            cleanup.operation = 16;
            code = child_call(ticket, ticket->callbacks.owner_boundary, &error);
        } else cleanup.operation = 17;
        (void)pthread_mutex_lock(&owner->mutex);
        if (code == 0) code = transition(ticket, cleanup.operation, error.status, error.bytes, error.extent, event);
        (void)pthread_mutex_unlock(&owner->mutex);
        free(error.bytes);
    }
    pthread_cleanup_pop(0);
    (void)pthread_mutex_lock(&owner->mutex); ticket_release(ticket);
    (void)pthread_mutex_unlock(&owner->mutex); return code;
}
int runtime_pool_validation_native_finish(struct runtime_pool_validation_native_owner *owner, struct runtime_pool_validation_native_handle handle,
                               struct runtime_pool_validation_native_event *event) {
    return finish(owner, handle, 1, event);
}
static int global_operation(struct runtime_pool_validation_native_owner *owner, uint64_t op,
                            struct runtime_pool_validation_native_event *event) {
    if (owner == NULL || event == NULL) return EINVAL;
    memset(event, 0, sizeof(*event));
    (void)pthread_mutex_lock(&owner->mutex);
    int code = temporary(owner, op, event);
    (void)pthread_mutex_unlock(&owner->mutex); return code;
}
int runtime_pool_validation_native_freeze(struct runtime_pool_validation_native_owner *o, struct runtime_pool_validation_native_event *e) { return global_operation(o, 10, e); }
int runtime_pool_validation_native_snapshot(struct runtime_pool_validation_native_owner *o, struct runtime_pool_validation_native_event *e) { return global_operation(o, 12, e); }
int runtime_pool_validation_native_drain(struct runtime_pool_validation_native_owner *owner, struct runtime_pool_validation_native_event *event) {
    if (owner == NULL || event == NULL) return EINVAL;
    memset(event, 0, sizeof(*event));
    (void)pthread_mutex_lock(&owner->mutex);
    int code;
    for (;;) {
        code = temporary(owner, 11, event);
        if (code != 0 || word(event->bytes + 16) != 2) break;
        runtime_pool_validation_native_event_free(event);
        (void)pthread_cond_wait(&owner->changed, &owner->mutex);
    }
    (void)pthread_mutex_unlock(&owner->mutex); return code;
}
int runtime_pool_validation_native_wake_descriptor(const struct runtime_pool_validation_native_owner *owner) { return owner == NULL ? -1 : owner->wake; }
#ifdef HIA_POOL_VALIDATION_NATIVE_TEST
int runtime_pool_validation_native_test_finish_generic(struct runtime_pool_validation_native_owner *owner,
    struct runtime_pool_validation_native_handle handle, struct runtime_pool_validation_native_event *event) {
    return finish(owner, handle, 0, event);
}
struct finish_test { struct runtime_pool_validation_native_owner *owner; struct runtime_pool_validation_native_handle handle; uint64_t completed; };
static void *finish_test_thread(void *raw) {
    struct finish_test *test = raw;
    struct runtime_pool_validation_native_event event = {0};
    int code = finish(test->owner, test->handle, 0, &event);
    test->completed = code == 0 ? 1 : 2;
    runtime_pool_validation_native_event_free(&event);
    return NULL;
}
int runtime_pool_validation_native_test_finish_in_thread(struct runtime_pool_validation_native_owner *owner,
    struct runtime_pool_validation_native_handle handle, uint64_t *completed) {
    if (owner == NULL || completed == NULL) return EINVAL;
    struct finish_test test = {.owner = owner, .handle = handle};
    pthread_t thread;
    int code = pthread_create(&thread, NULL, finish_test_thread, &test);
    if (code != 0) return code;
    code = pn_thread_join(&thread, NULL);
    *completed = test.completed;
    return code;
}
#endif
