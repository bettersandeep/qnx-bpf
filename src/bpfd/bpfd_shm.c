#include "bpfd_shm.h"

#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

#ifdef __QNX__
#include <sys/iomsg.h>
#include <sys/neutrino.h>
#include <sys/syspage.h>
#else
#include <pthread.h>
#include <signal.h>
#include <stdlib.h>
#include <sys/socket.h>
#include <sys/un.h>
#endif

#define NANOSECONDS_PER_SECOND 1000000000ULL

/* Short spins first, then sleeps. A lock held this long has a dead owner. */
#define LOCK_SPIN_LIMIT   100U
#define LOCK_SLEEP_NS     100000L
#define LOCK_SLEEP_LIMIT  20000U /* 2s dead-owner timeout: safely above SCHED_SPORADIC periods */

#define SNAPSHOT_ATTEMPTS 1000U

uint64_t bpfd_cycles(void)
{
#ifdef __QNX__
    return ClockCycles();
#elif defined(__aarch64__)
    uint64_t count;
    __asm__ volatile("mrs %0, cntvct_el0" : "=r"(count));
    return count;
#else
    struct timespec now;
    clock_gettime(CLOCK_MONOTONIC, &now);
    return (uint64_t)now.tv_sec * NANOSECONDS_PER_SECOND + (uint64_t)now.tv_nsec;
#endif
}

uint64_t bpfd_cycles_per_sec(void)
{
#ifdef __QNX__
    uint64_t rate = SYSPAGE_ENTRY(qtime)->cycles_per_sec;
    return rate != 0 ? rate : NANOSECONDS_PER_SECOND;
#elif defined(__aarch64__)
    uint64_t freq;
    __asm__ volatile("mrs %0, cntfrq_el0" : "=r"(freq));
    return freq != 0 ? freq : NANOSECONDS_PER_SECOND;
#else
    return NANOSECONDS_PER_SECOND;
#endif
}

uint64_t bpfd_cycles_to_ns(uint64_t cycles)
{
    uint64_t rate = bpfd_cycles_per_sec();

    /* Split the division so that large counts do not overflow 64 bits. */
    uint64_t whole_seconds = cycles / rate;
    uint64_t remainder = cycles % rate;
    return whole_seconds * NANOSECONDS_PER_SECOND + remainder * NANOSECONDS_PER_SECOND / rate;
}

static qnxbpf_shm_state_t *map_shared_page(int fd, bool writable)
{
    int protection = PROT_READ;
    if (writable) {
        protection |= PROT_WRITE;
    }

    void *address = mmap(NULL, sizeof(qnxbpf_shm_state_t), protection, MAP_SHARED, fd, 0);
    int saved_errno = errno;
    close(fd);
    if (address == MAP_FAILED) {
        errno = saved_errno;
        return NULL;
    }
    return address;
}

static void clear_shared_page(qnxbpf_shm_state_t *state)
{
    /* Move the counter forward, so a reader that is copying now will retry. */
    uint64_t old_sequence = __atomic_load_n(&state->seq_lock, __ATOMIC_RELAXED);
    uint64_t held = (old_sequence | 1U) + 2U;
    __atomic_store_n(&state->seq_lock, held, __ATOMIC_RELAXED);
    __atomic_thread_fence(__ATOMIC_RELEASE);

    size_t first_cleared = offsetof(qnxbpf_shm_state_t, active_prog_count);
    memset((uint8_t *)state + first_cleared, 0, sizeof(*state) - first_cleared);
    state->magic = QNXBPF_MAGIC;
    state->version = QNXBPF_ABI_VERSION;
    state->cycles_per_sec = bpfd_cycles_per_sec();

    bpfd_shm_write_unlock(state, held);
}

qnxbpf_shm_state_t *bpfd_shm_create(void)
{
    /* Everyone can read telemetry. Only the owner (qnx-bpfd) can write it. */
    mode_t old_mask = umask(0);
    int fd = shm_open(QNXBPF_SHM_PATH, O_RDWR | O_CREAT, 0644);
    umask(old_mask);
    if (fd == -1) {
        return NULL;
    }

    /* macOS allows ftruncate() only once per object, so resize only when needed. */
    struct stat info;
    bool resized = fstat(fd, &info) == 0;
    if (resized && info.st_size < (off_t)sizeof(qnxbpf_shm_state_t)) {
        resized = ftruncate(fd, (off_t)sizeof(qnxbpf_shm_state_t)) == 0;
    }
    if (!resized) {
        int saved_errno = errno;
        close(fd);
        errno = saved_errno;
        return NULL;
    }

    qnxbpf_shm_state_t *state = map_shared_page(fd, true);
    if (state != NULL) {
        clear_shared_page(state);
    }
    return state;
}

qnxbpf_shm_state_t *bpfd_shm_open(bool writable)
{
    int fd = shm_open(QNXBPF_SHM_PATH, writable ? O_RDWR : O_RDONLY, 0);
    if (fd == -1) {
        return NULL;
    }

    /* Touching a page past the end of the object raises SIGBUS, so check first. */
    struct stat info;
    if (fstat(fd, &info) != 0 || info.st_size < (off_t)sizeof(qnxbpf_shm_state_t)) {
        close(fd);
        errno = EAGAIN;
        return NULL;
    }

    qnxbpf_shm_state_t *state = map_shared_page(fd, writable);
    if (state == NULL) {
        return NULL;
    }
    if (state->magic != QNXBPF_MAGIC || state->version != QNXBPF_ABI_VERSION) {
        munmap(state, sizeof(*state));
        errno = EAGAIN;
        return NULL;
    }
    return state;
}

static bool advance_sequence(qnxbpf_shm_state_t *state, uint64_t expected, uint64_t desired)
{
    bool advanced = __atomic_compare_exchange_n(&state->seq_lock, &expected, desired, false,
                                                __ATOMIC_ACQUIRE, __ATOMIC_RELAXED);
    /* The odd value must be visible before any of the protected writes. */
    __atomic_thread_fence(__ATOMIC_RELEASE);
    return advanced;
}

bool bpfd_shm_try_write_lock(qnxbpf_shm_state_t *state, uint64_t *held)
{
    uint64_t sequence = __atomic_load_n(&state->seq_lock, __ATOMIC_RELAXED);
    if ((sequence & 1U) != 0) {
        return false;
    }
    if (!advance_sequence(state, sequence, sequence + 1U)) {
        return false;
    }
    *held = sequence + 1U;
    return true;
}

uint64_t bpfd_shm_write_lock(qnxbpf_shm_state_t *state)
{
    const struct timespec pause = { .tv_sec = 0, .tv_nsec = LOCK_SLEEP_NS };
    uint64_t held = 0;
    uint64_t watched_sequence = 0;
    unsigned waits = 0;

    while (!bpfd_shm_try_write_lock(state, &held)) {
        uint64_t sequence = __atomic_load_n(&state->seq_lock, __ATOMIC_RELAXED);
        if (sequence != watched_sequence) {
            watched_sequence = sequence;
            waits = 0;
        }
        waits++;
        if (waits <= LOCK_SPIN_LIMIT) {
            continue;
        }

        /*
         * One writer has held the lock for the whole wait, so it was killed in
         * the middle of an update. Take the lock over: the cost is one torn
         * statistic, and the alternative is a daemon that hangs forever.
         */
        bool owner_is_dead = waits > LOCK_SPIN_LIMIT + LOCK_SLEEP_LIMIT && (sequence & 1U) != 0;
        if (owner_is_dead && advance_sequence(state, sequence, sequence + 2U)) {
            return sequence + 2U;
        }
        nanosleep(&pause, NULL);
    }
    return held;
}

void bpfd_shm_write_unlock(qnxbpf_shm_state_t *state, uint64_t held)
{
    /* If the lock was taken over, the value no longer matches and stays as it is. */
    __atomic_compare_exchange_n(&state->seq_lock, &held, held + 1U, false,
                                __ATOMIC_RELEASE, __ATOMIC_RELAXED);
}

bool bpfd_shm_snapshot(const qnxbpf_shm_state_t *state, qnxbpf_shm_state_t *copy)
{
    for (unsigned attempt = 0; attempt < SNAPSHOT_ATTEMPTS; attempt++) {
        uint64_t before = __atomic_load_n(&state->seq_lock, __ATOMIC_ACQUIRE);
        if ((before & 1U) != 0) {
            sched_yield();
            continue;
        }
        memcpy(copy, state, sizeof(*copy));
        __atomic_thread_fence(__ATOMIC_ACQUIRE);
        uint64_t after = __atomic_load_n(&state->seq_lock, __ATOMIC_RELAXED);
        if (before == after) {
            return true;
        }
    }
    return false;
}

void bpfd_shm_append_event(qnxbpf_shm_state_t *state, uint32_t client_pid, uint32_t action,
                           uint32_t prog_id, int32_t err_code, const char *summary)
{
    /*
     * event_head counts every event and wraps at 2^32, a multiple of the ring
     * size. The next free slot is event_head % QNXBPF_EVENT_RING_SIZE.
     */
    uint32_t newest_slot = (state->event_head - 1U) % QNXBPF_EVENT_RING_SIZE;
    uint64_t next_sequence = state->events[newest_slot].seq + 1U;

    qnxbpf_event_t *event = &state->events[state->event_head % QNXBPF_EVENT_RING_SIZE];
    event->seq = next_sequence;
    event->timestamp_cycles = bpfd_cycles();
    event->client_pid = client_pid;
    event->action = action;
    event->prog_id = prog_id;
    event->err_code = err_code;
    snprintf(event->summary, sizeof(event->summary), "%s", summary);
    state->event_head++;

    if (action == BPFD_EVENT_SECPOL_EPERM) {
        state->secpol_eperm_count++;
    }
}

void bpfd_shm_log_event(qnxbpf_shm_state_t *state, uint32_t client_pid, uint32_t action,
                        uint32_t prog_id, int32_t err_code, const char *summary)
{
    uint64_t held = bpfd_shm_write_lock(state);
    bpfd_shm_append_event(state, client_pid, action, prog_id, err_code, summary);
    bpfd_shm_write_unlock(state, held);
}

unsigned bpfd_hist_bucket(uint64_t nanoseconds)
{
    uint64_t microseconds = nanoseconds / 1000U;
    unsigned bucket = 0;
    while (microseconds > 0 && bucket < QNXBPF_HIST_BUCKETS - 1U) {
        microseconds >>= 1;
        bucket++;
    }
    return bucket;
}

#ifdef __QNX__

int bpfd_dev_open(const char *path)
{
    return open(path, O_RDWR | O_CLOEXEC);
}

int bpfd_dev_read(int fd, void *buffer, size_t capacity, size_t *received)
{
    ssize_t count = read(fd, buffer, capacity);
    if (count == -1) {
        return errno;
    }
    *received = (size_t)count;
    return 0;
}

int bpfd_dev_write(int fd, const void *data, size_t length)
{
    ssize_t count = write(fd, data, length);
    if (count == -1) {
        return errno;
    }
    return (size_t)count == length ? 0 : EIO;
}

int bpfd_dev_devctl(int fd, uint32_t dcmd, const void *send, size_t send_len,
                    void *recv, size_t recv_len, size_t *received, int32_t *ret_val)
{
    io_devctl_t message;
    memset(&message, 0, sizeof(message));
    message.i.type = _IO_DEVCTL;
    message.i.combine_len = sizeof(message.i);
    message.i.dcmd = (int32_t)dcmd;
    message.i.nbytes = (int32_t)(send_len > recv_len ? send_len : recv_len);

    iov_t send_parts[2];
    iov_t reply_parts[2];
    SETIOV(&send_parts[0], &message.i, sizeof(message.i));
    SETIOV(&send_parts[1], (void *)(uintptr_t)send, send_len);
    SETIOV(&reply_parts[0], &message.o, sizeof(message.o));
    SETIOV(&reply_parts[1], recv, recv_len);

    if (MsgSendv(fd, send_parts, 2, reply_parts, 2) == -1) {
        return errno;
    }
    if (received != NULL) {
        size_t reply_len = message.o.nbytes > 0 ? (size_t)message.o.nbytes : 0;
        *received = reply_len < recv_len ? reply_len : recv_len;
    }
    if (ret_val != NULL) {
        *ret_val = message.o.ret_val;
    }
    return 0;
}

#else /* POSIX host simulation */

#define SIM_DEFAULT_DIR "/tmp/qnxbpf-sim"
#define SIM_MAX_DATA    sizeof(qnxbpf_load_req_t)

typedef struct sim_request {
    uint32_t op;
    uint32_t client_pid;
    uint32_t client_tid;
    uint32_t dcmd;
    uint32_t send_len;
    uint32_t recv_len;
} sim_request_t;

typedef struct sim_reply {
    int32_t  status;
    int32_t  ret_val;
    uint32_t length;
} sim_reply_t;

typedef struct sim_connection {
    int fd;
    bpfd_sim_handler_t handler;
} sim_connection_t;

static const char *sim_directory(void)
{
    const char *directory = getenv("QNXBPF_SIM_DIR");
    return directory != NULL ? directory : SIM_DEFAULT_DIR;
}

/* "/dev/priv/sensor0" becomes "<sim dir>/_dev_priv_sensor0". */
static int fill_socket_address(const char *path, struct sockaddr_un *address)
{
    memset(address, 0, sizeof(*address));
    address->sun_family = AF_UNIX;

    const char *directory = sim_directory();
    int length = snprintf(address->sun_path, sizeof(address->sun_path), "%s/%s", directory, path);
    if (length < 0 || (size_t)length >= sizeof(address->sun_path)) {
        return ENAMETOOLONG;
    }
    for (char *cursor = address->sun_path + strlen(directory) + 1; *cursor != '\0'; cursor++) {
        if (*cursor == '/') {
            *cursor = '_';
        }
    }
    return 0;
}

static bool read_exactly(int fd, void *buffer, size_t length)
{
    uint8_t *cursor = buffer;
    while (length > 0) {
        ssize_t count = read(fd, cursor, length);
        if (count == -1 && errno == EINTR) {
            continue;
        }
        if (count <= 0) {
            return false;
        }
        cursor += count;
        length -= (size_t)count;
    }
    return true;
}

static bool write_exactly(int fd, const void *data, size_t length)
{
    const uint8_t *cursor = data;
    while (length > 0) {
        ssize_t count = write(fd, cursor, length);
        if (count == -1 && errno == EINTR) {
            continue;
        }
        if (count <= 0) {
            return false;
        }
        cursor += count;
        length -= (size_t)count;
    }
    return true;
}

int bpfd_dev_open(const char *path)
{
    struct sockaddr_un address;
    int error = fill_socket_address(path, &address);
    if (error != 0) {
        errno = error;
        return -1;
    }

    /* A server that exits must give EPIPE, as a dead resource manager gives an error. */
    signal(SIGPIPE, SIG_IGN);

    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd == -1) {
        return -1;
    }
    if (connect(fd, (const struct sockaddr *)&address, sizeof(address)) == -1) {
        int saved_errno = errno;
        close(fd);
        /* A stale socket file means the same as a path that is not mounted. */
        errno = saved_errno == ECONNREFUSED ? ENOENT : saved_errno;
        return -1;
    }
    return fd;
}

static int exchange_message(int fd, const sim_request_t *request, const void *send,
                            void *recv, sim_reply_t *reply)
{
    if (!write_exactly(fd, request, sizeof(*request)) ||
        !write_exactly(fd, send, request->send_len) ||
        !read_exactly(fd, reply, sizeof(*reply))) {
        return EPIPE;
    }
    if (reply->length > request->recv_len) {
        return EPIPE;
    }
    if (!read_exactly(fd, recv, reply->length)) {
        return EPIPE;
    }
    return reply->status;
}

static sim_request_t new_request(uint32_t op, uint32_t dcmd, size_t send_len, size_t recv_len)
{
    sim_request_t request = {
        .op = op,
        .client_pid = (uint32_t)getpid(),
        .client_tid = 1,
        .dcmd = dcmd,
        .send_len = (uint32_t)send_len,
        .recv_len = (uint32_t)recv_len,
    };
    return request;
}

int bpfd_dev_read(int fd, void *buffer, size_t capacity, size_t *received)
{
    sim_request_t request = new_request(QNXBPF_OP_READ, 0, 0, capacity);
    sim_reply_t reply;
    int error = exchange_message(fd, &request, NULL, buffer, &reply);
    if (error == 0) {
        *received = reply.length;
    }
    return error;
}

int bpfd_dev_write(int fd, const void *data, size_t length)
{
    sim_request_t request = new_request(QNXBPF_OP_WRITE, 0, length, 0);
    sim_reply_t reply;
    return exchange_message(fd, &request, data, NULL, &reply);
}

int bpfd_dev_devctl(int fd, uint32_t dcmd, const void *send, size_t send_len,
                    void *recv, size_t recv_len, size_t *received, int32_t *ret_val)
{
    sim_request_t request = new_request(QNXBPF_OP_DEVCTL, dcmd, send_len, recv_len);
    sim_reply_t reply;
    int error = exchange_message(fd, &request, send, recv, &reply);
    if (error != 0) {
        return error;
    }
    if (received != NULL) {
        *received = reply.length;
    }
    if (ret_val != NULL) {
        *ret_val = reply.ret_val;
    }
    return 0;
}

static bool serve_one_message(const sim_connection_t *connection, uint8_t *data)
{
    sim_request_t request;
    if (!read_exactly(connection->fd, &request, sizeof(request))) {
        return false;
    }
    if (request.send_len > SIM_MAX_DATA) {
        return false;
    }
    if (!read_exactly(connection->fd, data, request.send_len)) {
        return false;
    }

    bpfd_sim_msg_t message = {
        .op = request.op,
        .client_pid = request.client_pid,
        .client_tid = request.client_tid,
        .dcmd = request.dcmd,
        .data = data,
        .data_len = request.send_len,
        .reply_capacity = request.recv_len < SIM_MAX_DATA ? request.recv_len
                                                          : (uint32_t)SIM_MAX_DATA,
        .reply_len = 0,
        .ret_val = 0,
    };
    sim_reply_t reply = { .status = 0, .ret_val = 0, .length = 0 };
    reply.status = connection->handler(&message);
    reply.ret_val = message.ret_val;
    if (reply.status == 0) {
        reply.length = message.reply_len;
    }
    return write_exactly(connection->fd, &reply, sizeof(reply)) &&
           write_exactly(connection->fd, data, reply.length);
}

static void *serve_connection(void *argument)
{
    sim_connection_t *connection = argument;
    uint8_t *data = malloc(SIM_MAX_DATA);
    if (data != NULL) {
        while (serve_one_message(connection, data)) {
        }
    }
    free(data);
    close(connection->fd);
    free(connection);
    return NULL;
}

static int open_listener(const char *path)
{
    const char *directory = sim_directory();
    if (mkdir(directory, 0700) == -1 && errno != EEXIST) {
        return -1;
    }
    /* /tmp is shared. Refuse a directory that another user made in advance. */
    struct stat info;
    if (lstat(directory, &info) == -1) {
        return -1;
    }
    if (!S_ISDIR(info.st_mode) || info.st_uid != geteuid()) {
        errno = EPERM;
        return -1;
    }

    struct sockaddr_un address;
    int error = fill_socket_address(path, &address);
    if (error != 0) {
        errno = error;
        return -1;
    }
    unlink(address.sun_path);

    int listener = socket(AF_UNIX, SOCK_STREAM, 0);
    if (listener == -1) {
        return -1;
    }
    if (bind(listener, (const struct sockaddr *)&address, sizeof(address)) == -1 ||
        listen(listener, 16) == -1) {
        int saved_errno = errno;
        close(listener);
        errno = saved_errno;
        return -1;
    }
    return listener;
}

int bpfd_sim_serve(const char *path, bpfd_sim_handler_t handler)
{
    signal(SIGPIPE, SIG_IGN);
    int listener = open_listener(path);
    if (listener == -1) {
        return errno;
    }

    for (;;) {
        int fd = accept(listener, NULL, NULL);
        if (fd == -1) {
            /* For example EMFILE. Wait, so that the loop does not use a full core. */
            const struct timespec pause = { .tv_sec = 0, .tv_nsec = 10000000L };
            nanosleep(&pause, NULL);
            continue;
        }

        sim_connection_t *connection = malloc(sizeof(*connection));
        if (connection == NULL) {
            close(fd);
            continue;
        }
        connection->fd = fd;
        connection->handler = handler;

        pthread_t thread;
        if (pthread_create(&thread, NULL, serve_connection, connection) != 0) {
            close(fd);
            free(connection);
            continue;
        }
        pthread_detach(thread);
    }
}

#endif
