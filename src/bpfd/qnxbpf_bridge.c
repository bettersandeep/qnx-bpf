/*
 * qnxbpf-bridge: HTTP, JSON and SSE view of the qnx-bpf telemetry page.
 *
 *   GET  /api/state    One JSON object. Field names match qnxbpf_abi.h.
 *   GET  /api/events   SSE. Each message is {"type":"event",...} for a new ring
 *                      event, or {"type":"state",...} four times per second.
 *   POST /api/control  One flat JSON object:
 *     {"action":"sporadic","enabled":true}
 *     {"action":"stress","enabled":true}
 *     {"action":"load","prog_id":0,"file":"filter.bpf.o","jit":false}
 *     {"action":"attach","prog_id":0,"enabled":true}
 *     {"action":"unload","prog_id":0}
 *
 * POST /api/control can change what clients of the sensor see. For that reason
 * the bridge listens on loopback unless -l says otherwise, refuses browser
 * requests from origins other than localhost and -o, and loads programs only
 * from the -d directory.
 */
#include <arpa/inet.h>
#include <errno.h>
#include <inttypes.h>
#include <netinet/in.h>
#include <pthread.h>
#include <signal.h>
#include <stdarg.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

#include "bpfd_shm.h"
#include "qnxbpf_abi.h"

#define MAX_CONNECTIONS      16
#define MAX_REQUEST_BYTES    24576U
#define MAX_JSON_BYTES       (256U * 1024U)
#define SOCKET_TIMEOUT_SEC   5

typedef struct bridge_config {
    const char *listen_address;
    uint16_t port;
    const char *allowed_origin; /* NULL = localhost origins only */
    const char *program_dir;
} bridge_config_t;

/*
 * Values that the "sporadic" action sends. The high priority is above the
 * control loop (50). With isolation off, probes can therefore disturb the loop.
 * With isolation on, they stay on core 1 and within 2 ms of each 10 ms.
 */
static const qnxbpf_config_req_t probe_schedule = {
    .sporadic_enabled = 0,
    .budget_ms = 2,
    .period_ms = 10,
    .low_prio = 8,
    .high_prio = 55,
    .probe_core_mask = 0x2,
};

static bridge_config_t config = {
    .listen_address = "127.0.0.1",
    .port = 8765,
    .allowed_origin = NULL,
    .program_dir = "bpf",
};

static atomic_int connection_count;

static qnxbpf_shm_state_t *shared_state;
static bool shared_state_is_writable;
static pthread_mutex_t shared_state_lock = PTHREAD_MUTEX_INITIALIZER;

typedef struct text {
    char *data;
    size_t length;
    size_t capacity;
    bool overflowed;
} text_t;

typedef struct request {
    char raw[MAX_REQUEST_BYTES + 1U];
    char method[8];
    char path[128];
    char origin[256]; /* empty = no Origin header */
    const char *body;
} request_t;

typedef struct connection {
    int fd;
    request_t request;
    qnxbpf_shm_state_t snapshot;
    text_t text;
} connection_t;

/* Maps the page on first use, because the daemon can start after the bridge. */
static qnxbpf_shm_state_t *get_shared_state(void)
{
    pthread_mutex_lock(&shared_state_lock);
    if (shared_state == NULL) {
        shared_state = bpfd_shm_open(true);
        shared_state_is_writable = shared_state != NULL;
        if (shared_state == NULL) {
            shared_state = bpfd_shm_open(false);
        }
    }
    qnxbpf_shm_state_t *state = shared_state;
    pthread_mutex_unlock(&shared_state_lock);
    return state;
}

__attribute__((format(printf, 2, 3)))
static void append_format(text_t *text, const char *format, ...)
{
    if (text->overflowed) {
        return;
    }
    size_t available = text->capacity - text->length;
    va_list arguments;
    va_start(arguments, format);
    int written = vsnprintf(text->data + text->length, available, format, arguments);
    va_end(arguments);
    if (written < 0 || (size_t)written >= available) {
        text->overflowed = true;
        return;
    }
    text->length += (size_t)written;
}

/* value can come from a BPF program, so do not trust its end or its bytes. */
static void append_json_string(text_t *text, const char *value, size_t max_length)
{
    append_format(text, "\"");
    for (size_t i = 0; i < max_length && value[i] != '\0'; i++) {
        unsigned char byte = (unsigned char)value[i];
        if (byte == '"' || byte == '\\') {
            append_format(text, "\\%c", byte);
        } else if (byte < 0x20 || byte > 0x7E) {
            append_format(text, "\\u%04x", byte);
        } else {
            append_format(text, "%c", byte);
        }
    }
    append_format(text, "\"");
}

static void append_number_array(text_t *text, const uint64_t *values, size_t count)
{
    append_format(text, "[");
    for (size_t i = 0; i < count; i++) {
        append_format(text, "%s%" PRIu64, i == 0 ? "" : ",", values[i]);
    }
    append_format(text, "]");
}

static void append_program(text_t *text, const qnxbpf_prog_stats_t *program)
{
    append_format(text, "{\"active\":%" PRIu32 ",\"prog_id\":%" PRIu32 ",\"exec_mode\":%" PRIu32
                        ",\"insn_count\":%" PRIu32 ",\"name\":",
                  program->active, program->prog_id, program->exec_mode, program->insn_count);
    append_json_string(text, program->name, sizeof(program->name));
    append_format(text, ",\"target_path\":");
    append_json_string(text, program->target_path, sizeof(program->target_path));
    append_format(text, ",\"invocations\":%" PRIu64 ",\"passes\":%" PRIu64 ",\"drops\":%" PRIu64
                        ",\"modifications\":%" PRIu64 ",\"injected_errors\":%" PRIu64,
                  program->invocations, program->passes, program->drops, program->modifications,
                  program->injected_errors);
    append_format(text, ",\"total_cycles\":%" PRIu64 ",\"max_cycles\":%" PRIu64
                        ",\"last_exec_ns\":%" PRIu64 "}",
                  program->total_cycles, program->max_cycles, program->last_exec_ns);
}

static void append_rt_metrics(text_t *text, const qnxbpf_rt_metrics_t *rt)
{
    append_format(text, "{\"sporadic_enabled\":%" PRIu32 ",\"stress_probe_active\":%" PRIu32
                        ",\"control_core\":%" PRIu32 ",\"probe_core\":%" PRIu32,
                  rt->sporadic_enabled, rt->stress_probe_active, rt->control_core, rt->probe_core);
    append_format(text, ",\"ticks_total\":%" PRIu64 ",\"deadline_misses\":%" PRIu64
                        ",\"p50_jitter_ns\":%" PRIu64 ",\"p99_jitter_ns\":%" PRIu64
                        ",\"max_jitter_ns\":%" PRIu64 ",\"hist_buckets\":",
                  rt->ticks_total, rt->deadline_misses, rt->p50_jitter_ns, rt->p99_jitter_ns,
                  rt->max_jitter_ns);
    append_number_array(text, rt->hist_buckets, QNXBPF_HIST_BUCKETS);
    append_format(text, "}");
}

static void append_event_fields(text_t *text, const qnxbpf_event_t *event)
{
    append_format(text, "\"seq\":%" PRIu64 ",\"timestamp_cycles\":%" PRIu64
                        ",\"client_pid\":%" PRIu32 ",\"action\":%" PRIu32 ",\"prog_id\":%" PRIu32
                        ",\"err_code\":%" PRId32 ",\"summary\":",
                  event->seq, event->timestamp_cycles, event->client_pid, event->action,
                  event->prog_id, event->err_code);
    append_json_string(text, event->summary, sizeof(event->summary));
}

static const qnxbpf_event_t *oldest_event_plus(const qnxbpf_shm_state_t *state, uint32_t offset)
{
    return &state->events[(state->event_head + offset) % QNXBPF_EVENT_RING_SIZE];
}

static void append_state_fields(text_t *text, const qnxbpf_shm_state_t *state)
{
#ifdef __QNX__
#if defined(__aarch64__)
    const char *target_os = "QNX OS 8.0";
    const char *target_arch = "aarch64le";
#else
    const char *target_os = "QNX OS 8.0";
    const char *target_arch = "x86_64";
#endif
#else
    const char *target_os = "POSIX Host Simulation";
    const char *target_arch = "host";
#endif
    append_format(text, "\"target\":{\"os\":\"%s\",\"arch\":\"%s\"},\"version\":%" PRIu32
                        ",\"cycles_per_sec\":%" PRIu64
                        ",\"active_prog_count\":%" PRIu32 ",\"secpol_eperm_count\":%" PRIu32
                        ",\"map_values\":",
                  target_os, target_arch,
                  state->version, state->cycles_per_sec, state->active_prog_count,
                  state->secpol_eperm_count);
    append_number_array(text, state->map_values, QNXBPF_MAP_ENTRIES);

    append_format(text, ",\"progs\":[");
    bool is_first = true;
    for (uint32_t i = 0; i < QNXBPF_MAX_PROGS; i++) {
        /* A loaded program always has instructions. Skip the free slots. */
        if (state->progs[i].insn_count == 0 && state->progs[i].active == 0) {
            continue;
        }
        append_format(text, "%s", is_first ? "" : ",");
        append_program(text, &state->progs[i]);
        is_first = false;
    }
    append_format(text, "],\"rt\":");
    append_rt_metrics(text, &state->rt);
}

static void append_event_array(text_t *text, const qnxbpf_shm_state_t *state)
{
    append_format(text, "[");
    bool is_first = true;
    for (uint32_t i = 0; i < QNXBPF_EVENT_RING_SIZE; i++) {
        const qnxbpf_event_t *event = oldest_event_plus(state, i);
        if (event->seq == 0) {
            continue;
        }
        append_format(text, "%s{", is_first ? "" : ",");
        append_event_fields(text, event);
        append_format(text, "}");
        is_first = false;
    }
    append_format(text, "]");
}

static bool send_all(int fd, const char *data, size_t length)
{
    while (length > 0) {
        ssize_t count = send(fd, data, length, 0);
        if (count == -1 && errno == EINTR) {
            continue;
        }
        if (count <= 0) {
            return false;
        }
        data += count;
        length -= (size_t)count;
    }
    return true;
}

static bool starts_with_origin(const char *origin, const char *host)
{
    size_t length = strlen(host);
    if (strncmp(origin, host, length) != 0) {
        return false;
    }
    return origin[length] == '\0' || origin[length] == ':';
}

static bool is_allowed_origin(const char *origin)
{
    if (config.allowed_origin != NULL && strcmp(origin, config.allowed_origin) == 0) {
        return true;
    }
    return starts_with_origin(origin, "http://localhost") ||
           starts_with_origin(origin, "http://127.0.0.1");
}

static bool send_headers(connection_t *connection, const char *status, const char *content_type,
                         const char *extra_headers)
{
    char cors[512] = "";
    const char *origin = connection->request.origin;
    if (origin[0] != '\0' && is_allowed_origin(origin)) {
        snprintf(cors, sizeof(cors),
                 "Access-Control-Allow-Origin: %s\r\n"
                 "Access-Control-Allow-Methods: GET, POST, OPTIONS\r\n"
                 "Access-Control-Allow-Headers: Content-Type\r\n",
                 origin);
    }

    char headers[1024];
    int length = snprintf(headers, sizeof(headers),
                          "HTTP/1.1 %s\r\n"
                          "Content-Type: %s\r\n"
                          "Cache-Control: no-store\r\n"
                          "Vary: Origin\r\n"
                          "Connection: close\r\n"
                          "%s%s\r\n",
                          status, content_type, cors, extra_headers);
    if (length < 0 || (size_t)length >= sizeof(headers)) {
        return false;
    }
    return send_all(connection->fd, headers, (size_t)length);
}

static void send_json(connection_t *connection, const char *status)
{
    const text_t *text = &connection->text;
    char content_length[64];
    if (text->overflowed) {
        send_headers(connection, "500 Internal Server Error", "application/json",
                     "Content-Length: 0\r\n");
        return;
    }
    snprintf(content_length, sizeof(content_length), "Content-Length: %zu\r\n", text->length);
    if (send_headers(connection, status, "application/json", content_length)) {
        send_all(connection->fd, text->data, text->length);
    }
}

static void reset_text(text_t *text)
{
    text->length = 0;
    text->overflowed = false;
}

static void send_result_with_prog(connection_t *connection, const char *status, int error,
                                  const char *message, bool has_prog_id, uint32_t prog_id)
{
    text_t *text = &connection->text;
    reset_text(text);
    append_format(text, "{\"ok\":%s,\"errno\":%d,\"message\":", error == 0 ? "true" : "false",
                  error);
    append_json_string(text, message, strlen(message));
    if (has_prog_id) {
        append_format(text, ",\"prog_id\":%" PRIu32, prog_id);
    }
    if (error != 0) {
        append_format(text, ",\"error\":");
        append_json_string(text, message, strlen(message));
    }
    append_format(text, "}\n");
    send_json(connection, status);
}

static void send_result(connection_t *connection, const char *status, int error,
                        const char *message)
{
    send_result_with_prog(connection, status, error, message, false, 0U);
}

static void send_error(connection_t *connection, int error)
{
    const char *status = "502 Bad Gateway";
    if (error == EINVAL) {
        status = "400 Bad Request";
    } else if (error == EACCES || error == EPERM) {
        status = "403 Forbidden";
    } else if (error == EEXIST) {
        status = "409 Conflict";
    }
    send_result(connection, status, error, strerror(error));
}

/* Copies a header value. Returns false if the header is present but exceeds value_size. */
static bool copy_header(const char *headers, const char *name, char *value, size_t value_size)
{
    value[0] = '\0';
    size_t name_length = strlen(name);
    const char *line = strstr(headers, "\r\n");
    while (line != NULL) {
        line += 2;
        if (strncasecmp(line, name, name_length) == 0 && line[name_length] == ':') {
            const char *start = line + name_length + 1;
            start += strspn(start, " \t");
            size_t length = strcspn(start, "\r\n");
            if (length >= value_size) {
                return false;
            }
            memcpy(value, start, length);
            value[length] = '\0';
            return true;
        }
        line = strstr(line, "\r\n");
    }
    return true;
}

/* Returns false if the request is malformed, too large or too slow. */
static bool read_request(int fd, request_t *request)
{
    size_t received = 0;
    char *header_end = NULL;
    while (header_end == NULL) {
        if (received == MAX_REQUEST_BYTES) {
            return false;
        }
        ssize_t count = recv(fd, request->raw + received, MAX_REQUEST_BYTES - received, 0);
        if (count == -1 && errno == EINTR) {
            continue;
        }
        if (count <= 0) {
            return false;
        }
        received += (size_t)count;
        request->raw[received] = '\0';
        header_end = strstr(request->raw, "\r\n\r\n");
    }

    /* Split headers from the body, but keep the last line end for copy_header(). */
    char *body = header_end + 4;
    header_end[2] = '\0';
    if (sscanf(request->raw, "%7s %127s", request->method, request->path) != 2) {
        return false;
    }
    if (!copy_header(request->raw, "Origin", request->origin, sizeof(request->origin))) {
        /* Mark oversized Origin as a non-local value so CORS/CSRF check rejects it with 403. */
        snprintf(request->origin, sizeof(request->origin), "http://oversized-origin.invalid");
    }

    char length_text[16];
    if (!copy_header(request->raw, "Content-Length", length_text, sizeof(length_text))) {
        return false;
    }
    unsigned long body_length = 0;
    if (length_text[0] != '\0') {
        char *end = NULL;
        body_length = strtoul(length_text, &end, 10);
        if (end == length_text || *end != '\0') {
            return false;
        }
    }
    size_t body_offset = (size_t)(body - request->raw);
    if (body_length > MAX_REQUEST_BYTES - body_offset) {
        return false;
    }
    while (received < body_offset + body_length) {
        ssize_t count = recv(fd, request->raw + received, body_offset + body_length - received, 0);
        if (count == -1 && errno == EINTR) {
            continue;
        }
        if (count <= 0) {
            return false;
        }
        received += (size_t)count;
    }
    request->raw[body_offset + body_length] = '\0';
    request->body = body;
    return true;
}

/*
 * Finds the value of a key in a flat object. Returns NULL if it is not there.
 * ponytail: this is a text search, so nested objects and escaped strings do not
 * work. That is enough for the five commands. Use a real parser if they grow.
 */
static const char *find_json_value(const char *json, const char *key)
{
    char quoted_key[40];
    snprintf(quoted_key, sizeof(quoted_key), "\"%s\"", key);

    const char *match = strstr(json, quoted_key);
    while (match != NULL) {
        const char *cursor = match + strlen(quoted_key);
        cursor += strspn(cursor, " \t\r\n");
        if (*cursor == ':') {
            cursor++;
            return cursor + strspn(cursor, " \t\r\n");
        }
        match = strstr(match + 1, quoted_key);
    }
    return NULL;
}

static bool parse_json_string(const char *json, const char *key, char *value, size_t value_size)
{
    const char *start = find_json_value(json, key);
    if (start == NULL || *start != '"') {
        return false;
    }
    start++;
    size_t length = strcspn(start, "\"\\");
    if (start[length] != '"' || length >= value_size) {
        return false;
    }
    memcpy(value, start, length);
    value[length] = '\0';
    return true;
}

static bool is_json_delimiter(char ch)
{
    return ch == '\0' || ch == ',' || ch == '}' || ch == ']' || ch == ' ' || ch == '\t' ||
           ch == '\r' || ch == '\n';
}

static bool parse_json_bool(const char *json, const char *key, bool *value)
{
    const char *start = find_json_value(json, key);
    if (start == NULL) {
        return false;
    }
    if (strncmp(start, "true", 4) == 0 && is_json_delimiter(start[4])) {
        *value = true;
        return true;
    }
    if (strncmp(start, "false", 5) == 0 && is_json_delimiter(start[5])) {
        *value = false;
        return true;
    }
    if (start[0] == '1' && is_json_delimiter(start[1])) {
        *value = true;
        return true;
    }
    if (start[0] == '0' && is_json_delimiter(start[1])) {
        *value = false;
        return true;
    }
    return false;
}

static bool parse_json_u32(const char *json, const char *key, uint32_t *out)
{
    const char *start = find_json_value(json, key);
    if (start == NULL || *start < '0' || *start > '9') {
        return false;
    }
    char *end = NULL;
    unsigned long number = strtoul(start, &end, 10);
    if (end == start || !is_json_delimiter(*end) || number > UINT32_MAX) {
        return false;
    }
    *out = (uint32_t)number;
    return true;
}

static bool parse_prog_id(const char *json, uint32_t *prog_id)
{
    uint32_t number = 0;
    if (!parse_json_u32(json, "prog_id", &number) || number >= QNXBPF_MAX_PROGS) {
        return false;
    }
    *prog_id = number;
    return true;
}

static int base64_value(unsigned char ch)
{
    if (ch >= 'A' && ch <= 'Z') {
        return ch - 'A';
    }
    if (ch >= 'a' && ch <= 'z') {
        return ch - 'a' + 26;
    }
    if (ch >= '0' && ch <= '9') {
        return ch - '0' + 52;
    }
    if (ch == '+') {
        return 62;
    }
    if (ch == '/') {
        return 63;
    }
    return -1;
}

static bool decode_base64(const char *encoded, uint8_t *out, size_t max_out, size_t *out_len)
{
    size_t len = strlen(encoded);
    if (len == 0 || (len % 4U) != 0) {
        return false;
    }
    size_t written = 0;
    for (size_t i = 0; i < len; i += 4U) {
        int a = base64_value((unsigned char)encoded[i]);
        int b = base64_value((unsigned char)encoded[i + 1U]);
        int c = encoded[i + 2U] == '=' ? -2 : base64_value((unsigned char)encoded[i + 2U]);
        int d = encoded[i + 3U] == '=' ? -2 : base64_value((unsigned char)encoded[i + 3U]);
        if (a < 0 || b < 0 || c == -1 || d == -1 || (c == -2 && d != -2)) {
            return false;
        }
        if (written >= max_out) {
            return false;
        }
        out[written++] = (uint8_t)((a << 2) | (b >> 4));
        if (c >= 0) {
            if (written >= max_out) {
                return false;
            }
            out[written++] = (uint8_t)(((b & 0x0F) << 4) | (c >> 2));
        }
        if (d >= 0) {
            if (written >= max_out) {
                return false;
            }
            out[written++] = (uint8_t)(((c & 0x03) << 6) | d);
        }
    }
    *out_len = written;
    return written > 0;
}

/* Returns 0 or an errno value, like all the control actions below. */
static int send_daemon_command(uint32_t dcmd, const void *send, size_t send_len, void *recv,
                               size_t recv_len)
{
    int fd = bpfd_dev_open(QNXBPF_DEV_PATH);
    if (fd == -1) {
        return errno;
    }
    int error = bpfd_dev_devctl(fd, dcmd, send, send_len, recv, recv_len, NULL, NULL);
    close(fd);
    return error;
}

static int set_sporadic_isolation(const char *body, bool enabled)
{
    qnxbpf_config_req_t request = probe_schedule;
    request.sporadic_enabled = enabled ? 1U : 0U;
    uint32_t val = 0;
    if (body != NULL) {
        if (parse_json_u32(body, "budget_ms", &val)) {
            request.budget_ms = val;
        }
        if (parse_json_u32(body, "period_ms", &val)) {
            request.period_ms = val;
        }
        if (parse_json_u32(body, "low_prio", &val)) {
            request.low_prio = val;
        }
        if (parse_json_u32(body, "high_prio", &val)) {
            request.high_prio = val;
        }
        if (parse_json_u32(body, "probe_core_mask", &val)) {
            request.probe_core_mask = val;
        }
    }
    return send_daemon_command((uint32_t)DCMD_QNXBPF_CONFIG, &request, sizeof(request), NULL, 0);
}

static pthread_rwlock_t shm_local_lock = PTHREAD_RWLOCK_INITIALIZER;

/* rt_control_loop owns the stress threads. They follow this flag. */
static int set_stress_probe(bool enabled)
{
    qnxbpf_shm_state_t *state = get_shared_state();
    if (state == NULL) {
        return ENOENT;
    }
    if (!shared_state_is_writable) {
        return EACCES;
    }
    pthread_rwlock_wrlock(&shm_local_lock);
    uint64_t held = bpfd_shm_write_lock(state);
    state->rt.stress_probe_active = enabled ? 1U : 0U;
    bpfd_shm_write_unlock(state, held);
    pthread_rwlock_unlock(&shm_local_lock);
    return 0;
}

static int probe_mediated_read(char *detail, size_t detail_size)
{
    int fd = bpfd_dev_open(QNXBPF_PUB_SENSOR_PATH);
    if (fd == -1) {
        int err = errno;
        snprintf(detail, detail_size, "open %s failed: %s", QNXBPF_PUB_SENSOR_PATH, strerror(err));
        return err;
    }
    uint8_t sample[16];
    size_t received = 0;
    int err = bpfd_dev_read(fd, sample, sizeof(sample), &received);
    close(fd);
    if (err != 0) {
        snprintf(detail, detail_size, "mediated read %s returned %s", QNXBPF_PUB_SENSOR_PATH,
                 strerror(err));
        return err;
    }
    snprintf(detail, detail_size, "mediated read %s returned %zu bytes", QNXBPF_PUB_SENSOR_PATH,
             received);
    return 0;
}

static int probe_direct_access(char *detail, size_t detail_size)
{
    int fd = bpfd_dev_open(QNXBPF_PRIV_SENSOR_PATH);
    if (fd == -1) {
        int err = errno;
        if (err == EPERM) {
            qnxbpf_shm_state_t *state = get_shared_state();
            if (state != NULL && shared_state_is_writable) {
                pthread_rwlock_wrlock(&shm_local_lock);
                uint64_t held = bpfd_shm_write_lock(state);
                bpfd_shm_append_event(state, (uint32_t)getpid(), QNXBPF_ACTION_SECPOL_EPERM, 0U,
                                      err, "direct open /dev/priv/sensor0 denied by secpol");
                bpfd_shm_write_unlock(state, held);
                pthread_rwlock_unlock(&shm_local_lock);
            }
            snprintf(detail, detail_size, "direct open %s denied by secpol (%s)",
                     QNXBPF_PRIV_SENSOR_PATH, strerror(err));
            return 0;
        }
        if (err == EACCES) {
            snprintf(detail, detail_size,
                     "direct open %s denied by file mode (%s, not secpol EPERM)",
                     QNXBPF_PRIV_SENSOR_PATH, strerror(err));
            return 0;
        }
        snprintf(detail, detail_size, "direct open %s failed: %s", QNXBPF_PRIV_SENSOR_PATH,
                 strerror(err));
        return err;
    }
    close(fd);
    snprintf(detail, detail_size, "direct open %s succeeded (secpol not enforced in this session)",
             QNXBPF_PRIV_SENSOR_PATH);
    return 0;
}

static int read_program_file(const char *file_name, qnxbpf_load_req_t *request)
{
    /* Only a plain name: a path could make the bridge read any file. */
    if (file_name[0] == '.' || strchr(file_name, '/') != NULL) {
        return EINVAL;
    }
    char path[512];
    int length = snprintf(path, sizeof(path), "%s/%s", config.program_dir, file_name);
    if (length < 0 || (size_t)length >= sizeof(path)) {
        return EINVAL;
    }

    FILE *file = fopen(path, "rb");
    if (file == NULL) {
        return errno;
    }
    size_t size = fread(request->code, 1, sizeof(request->code), file);
    bool is_too_large = size == sizeof(request->code) && fgetc(file) != EOF;
    bool has_failed = ferror(file) != 0;
    fclose(file);
    if (has_failed) {
        return EIO;
    }
    if (size == 0 || is_too_large) {
        return EINVAL;
    }

    request->code_len = (uint32_t)size;
    request->is_elf = size >= 4 && memcmp(request->code, "\177ELF", 4) == 0 ? 1U : 0U;
    snprintf(request->name, sizeof(request->name), "%s", file_name);
    return 0;
}

/* report_message gets the verifier message if the program is rejected. */
static int load_program_file(const char *body, uint32_t prog_id, char *report_message,
                             size_t report_size)
{
    char file_name[QNXBPF_MAX_NAME];
    if (!parse_json_string(body, "file", file_name, sizeof(file_name))) {
        return EINVAL;
    }
    bool use_jit = false;
    parse_json_bool(body, "jit", &use_jit);

    qnxbpf_load_req_t *request = calloc(1, sizeof(*request));
    if (request == NULL) {
        return ENOMEM;
    }
    request->prog_id = prog_id;
    request->exec_mode = use_jit ? QNXBPF_MODE_JIT : QNXBPF_MODE_INTERPRETER;
    snprintf(request->target_path, sizeof(request->target_path), "%s", QNXBPF_PUB_SENSOR_PATH);

    int error = read_program_file(file_name, request);
    if (error == 0) {
        error = send_daemon_command((uint32_t)DCMD_QNXBPF_LOAD, request, sizeof(*request), request,
                                    sizeof(*request));
    }
    if (error == 0 && request->report.passed == 0) {
        request->report.error_msg[sizeof(request->report.error_msg) - 1U] = '\0';
        snprintf(report_message, report_size, "%s", request->report.error_msg);
        error = EINVAL;
    }
    free(request);
    return error;
}

static pthread_mutex_t load_lock = PTHREAD_MUTEX_INITIALIZER;

static int attach_program_path(uint32_t prog_id, const char *target_path)
{
    qnxbpf_attach_req_t request;
    memset(&request, 0, sizeof(request));
    request.prog_id = prog_id;
    request.attach = 1U;
    snprintf(request.target_path, sizeof(request.target_path), "%s",
             target_path != NULL && target_path[0] != '\0' ? target_path : QNXBPF_PUB_SENSOR_PATH);
    return send_daemon_command((uint32_t)DCMD_QNXBPF_ATTACH, &request, sizeof(request), NULL, 0);
}

static int detach_program(uint32_t prog_id)
{
    qnxbpf_attach_req_t request;
    memset(&request, 0, sizeof(request));
    request.prog_id = prog_id;
    request.attach = 0U;
    snprintf(request.target_path, sizeof(request.target_path), "%s", QNXBPF_PUB_SENSOR_PATH);
    return send_daemon_command((uint32_t)DCMD_QNXBPF_ATTACH, &request, sizeof(request), NULL, 0);
}

static bool pick_free_prog_id(uint32_t *out_id, bool *needs_unload)
{
    *needs_unload = false;
    const qnxbpf_shm_state_t *state = get_shared_state();
    if (state == NULL) {
        *out_id = 0U;
        return true;
    }
    qnxbpf_shm_state_t *snap = malloc(sizeof(*snap));
    if (snap == NULL) {
        return false;
    }
    pthread_rwlock_rdlock(&shm_local_lock);
    bool ok = bpfd_shm_snapshot(state, snap);
    pthread_rwlock_unlock(&shm_local_lock);
    bool found = false;
    if (ok) {
        for (uint32_t i = 0; i < QNXBPF_MAX_PROGS; i++) {
            if (snap->progs[i].active == 0 && snap->progs[i].insn_count == 0) {
                *out_id = i;
                found = true;
                break;
            }
        }
        if (!found) {
            for (uint32_t i = 0; i < QNXBPF_MAX_PROGS; i++) {
                if (snap->progs[i].active == 0) {
                    *out_id = i;
                    *needs_unload = true;
                    found = true;
                    break;
                }
            }
        }
    }
    free(snap);
    return found;
}

static int load_and_attach_b64(const char *body, bool has_prog_id, uint32_t *prog_id_io,
                               char *report_message, size_t report_size)
{
    char *b64_buf = malloc(16384U);
    if (b64_buf == NULL) {
        return ENOMEM;
    }
    if (!parse_json_string(body, "code_b64", b64_buf, 16384U)) {
        free(b64_buf);
        return EINVAL;
    }
    qnxbpf_load_req_t *request = calloc(1, sizeof(*request));
    if (request == NULL) {
        free(b64_buf);
        return ENOMEM;
    }
    size_t decoded_len = 0;
    if (!decode_base64(b64_buf, request->code, sizeof(request->code), &decoded_len)) {
        free(b64_buf);
        free(request);
        return EINVAL;
    }
    free(b64_buf);

    uint32_t exec_mode = QNXBPF_MODE_INTERPRETER;
    if (find_json_value(body, "exec_mode") != NULL) {
        if (!parse_json_u32(body, "exec_mode", &exec_mode) || exec_mode > QNXBPF_MODE_JIT) {
            free(request);
            return EINVAL;
        }
    }
    uint32_t is_elf = 1U;
    if (find_json_value(body, "is_elf") != NULL) {
        if (!parse_json_u32(body, "is_elf", &is_elf) || is_elf > 1U) {
            free(request);
            return EINVAL;
        }
    }
    request->code_len = (uint32_t)decoded_len;
    request->exec_mode = exec_mode;
    request->is_elf = is_elf;
    if (!parse_json_string(body, "target_path", request->target_path,
                           sizeof(request->target_path))) {
        snprintf(request->target_path, sizeof(request->target_path), "%s", QNXBPF_PUB_SENSOR_PATH);
    }

    pthread_mutex_lock(&load_lock);
    uint32_t prog_id = *prog_id_io;
    bool needs_unload = false;
    if (!has_prog_id && !pick_free_prog_id(&prog_id, &needs_unload)) {
        pthread_mutex_unlock(&load_lock);
        free(request);
        return ENOSPC;
    }
    if (needs_unload) {
        send_daemon_command((uint32_t)DCMD_QNXBPF_UNLOAD, &prog_id, sizeof(prog_id), NULL, 0);
    }
    *prog_id_io = prog_id;
    request->prog_id = prog_id;
    if (!parse_json_string(body, "name", request->name, sizeof(request->name))) {
        snprintf(request->name, sizeof(request->name), "probe_%u", prog_id);
    }

    int error = send_daemon_command((uint32_t)DCMD_QNXBPF_LOAD, request, sizeof(*request), request,
                                    sizeof(*request));
    if (error == 0 && request->report.passed == 0) {
        request->report.error_msg[sizeof(request->report.error_msg) - 1U] = '\0';
        snprintf(report_message, report_size, "%s", request->report.error_msg);
        pthread_mutex_unlock(&load_lock);
        free(request);
        return EINVAL;
    }
    if (error == 0) {
        error = attach_program_path(prog_id, request->target_path);
        if (error != 0) {
            send_daemon_command((uint32_t)DCMD_QNXBPF_UNLOAD, &prog_id, sizeof(prog_id), NULL, 0);
        }
    }
    pthread_mutex_unlock(&load_lock);
    free(request);
    return error;
}

static void handle_control(connection_t *connection)
{
    const char *body = connection->request.body;
    char action[24];
    char report_message[128] = "";
    bool enabled = false;
    uint32_t prog_id = 0;
    bool has_enabled = parse_json_bool(body, "enabled", &enabled);
    bool has_prog_id = parse_prog_id(body, &prog_id);
    bool reply_prog_id = false;

    int error = EINVAL;
    if (!parse_json_string(body, "action", action, sizeof(action))) {
        error = EINVAL;
    } else if (strcmp(action, "sporadic") == 0 && has_enabled) {
        error = set_sporadic_isolation(body, enabled);
    } else if (strcmp(action, "stress") == 0 && has_enabled) {
        error = set_stress_probe(enabled);
    } else if (strcmp(action, "config") == 0) {
        bool sp_val = false;
        bool st_val = false;
        bool has_sp = parse_json_bool(body, "sporadic_enabled", &sp_val);
        bool has_st = parse_json_bool(body, "stress_probe_active", &st_val);
        if (!has_sp && !has_st) {
            error = EINVAL;
        } else {
            error = 0;
            if (has_sp) {
                error = set_sporadic_isolation(body, sp_val);
            }
            if (error == 0 && has_st) {
                error = set_stress_probe(st_val);
            }
        }
    } else if (strcmp(action, "load_attach") == 0) {
        error = load_and_attach_b64(body, has_prog_id, &prog_id, report_message,
                                    sizeof(report_message));
        reply_prog_id = (error == 0);
    } else if (strcmp(action, "load") == 0 && has_prog_id) {
        error = load_program_file(body, prog_id, report_message, sizeof(report_message));
        reply_prog_id = (error == 0);
    } else if (strcmp(action, "attach") == 0 && has_prog_id && has_enabled) {
        error = enabled ? attach_program_path(prog_id, QNXBPF_PUB_SENSOR_PATH)
                        : detach_program(prog_id);
        reply_prog_id = (error == 0);
    } else if (strcmp(action, "detach") == 0 && has_prog_id) {
        error = detach_program(prog_id);
        reply_prog_id = (error == 0);
    } else if (strcmp(action, "unload") == 0 && has_prog_id) {
        error = send_daemon_command((uint32_t)DCMD_QNXBPF_UNLOAD, &prog_id, sizeof(prog_id), NULL,
                                    0);
        reply_prog_id = (error == 0);
    } else if (strcmp(action, "probe_read") == 0) {
        error = probe_mediated_read(report_message, sizeof(report_message));
    } else if (strcmp(action, "probe_direct") == 0) {
        error = probe_direct_access(report_message, sizeof(report_message));
    }

    if (error == 0) {
        const char *ok_msg = report_message[0] != '\0' ? report_message : "done";
        send_result_with_prog(connection, "200 OK", 0, ok_msg, reply_prog_id, prog_id);
    } else if (report_message[0] != '\0') {
        send_result(connection, "422 Unprocessable Content", error, report_message);
    } else {
        send_error(connection, error);
    }
}

static void handle_state(connection_t *connection)
{
    const qnxbpf_shm_state_t *state = get_shared_state();
    bool snapped = false;
    if (state != NULL) {
        pthread_rwlock_rdlock(&shm_local_lock);
        snapped = bpfd_shm_snapshot(state, &connection->snapshot);
        pthread_rwlock_unlock(&shm_local_lock);
    }
    if (!snapped) {
        send_result(connection, "503 Service Unavailable", EAGAIN, "telemetry is not available");
        return;
    }
    text_t *text = &connection->text;
    reset_text(text);
    append_format(text, "{");
    append_state_fields(text, &connection->snapshot);
    append_format(text, ",\"events\":");
    append_event_array(text, &connection->snapshot);
    append_format(text, "}\n");
    send_json(connection, "200 OK");
}

static void handle_request(connection_t *connection)
{
    const request_t *request = &connection->request;
    if (!read_request(connection->fd, &connection->request)) {
        send_result(connection, "400 Bad Request", EINVAL, "malformed request");
        return;
    }

    bool is_get = strcmp(request->method, "GET") == 0;
    bool is_post = strcmp(request->method, "POST") == 0;
    if (strcmp(request->method, "OPTIONS") == 0) {
        send_headers(connection, "204 No Content", "text/plain", "");
    } else if (is_get && (strcmp(request->path, "/api/state") == 0 ||
                          strcmp(request->path, "/api/status") == 0)) {
        handle_state(connection);
    } else if (is_post && strcmp(request->path, "/api/control") == 0) {
        /* CORS does not stop a "simple" cross-site POST, so refuse it here. */
        if (request->origin[0] != '\0' && !is_allowed_origin(request->origin)) {
            send_result(connection, "403 Forbidden", EPERM, "origin is not allowed");
        } else {
            handle_control(connection);
        }
    } else {
        send_result(connection, "404 Not Found", ENOENT, "no such endpoint");
    }
}

static void *serve_connection(void *argument)
{
    connection_t *connection = argument;
    handle_request(connection);
    close(connection->fd);
    free(connection->text.data);
    free(connection);
    atomic_fetch_sub(&connection_count, 1);
    return NULL;
}

static void start_connection(int fd)
{
    const struct timeval timeout = { .tv_sec = SOCKET_TIMEOUT_SEC, .tv_usec = 0 };
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout));

    if (atomic_fetch_add(&connection_count, 1) >= MAX_CONNECTIONS) {
        atomic_fetch_sub(&connection_count, 1);
        close(fd);
        return;
    }

    connection_t *connection = calloc(1, sizeof(*connection));
    char *buffer = malloc(MAX_JSON_BYTES);
    if (connection != NULL && buffer != NULL) {
        connection->fd = fd;
        connection->text.data = buffer;
        connection->text.capacity = MAX_JSON_BYTES;

        pthread_t thread;
        if (pthread_create(&thread, NULL, serve_connection, connection) == 0) {
            pthread_detach(thread);
            return;
        }
    }
    atomic_fetch_sub(&connection_count, 1);
    free(buffer);
    free(connection);
    close(fd);
}

static int open_listener(void)
{
    struct sockaddr_in address;
    memset(&address, 0, sizeof(address));
    address.sin_family = AF_INET;
    address.sin_port = htons(config.port);
    if (inet_pton(AF_INET, config.listen_address, &address.sin_addr) != 1) {
        errno = EINVAL;
        return -1;
    }

    int listener = socket(AF_INET, SOCK_STREAM, 0);
    if (listener == -1) {
        return -1;
    }
    int reuse = 1;
    setsockopt(listener, SOL_SOCKET, SO_REUSEADDR, &reuse, sizeof(reuse));
    if (bind(listener, (const struct sockaddr *)&address, sizeof(address)) == -1 ||
        listen(listener, 16) == -1) {
        int saved_errno = errno;
        close(listener);
        errno = saved_errno;
        return -1;
    }
    return listener;
}

static bool parse_options(int argc, char **argv)
{
    int option;
    while ((option = getopt(argc, argv, "l:p:o:d:")) != -1) {
        switch (option) {
        case 'l':
            config.listen_address = optarg;
            break;
        case 'p': {
            char *end = NULL;
            unsigned long port = strtoul(optarg, &end, 10);
            if (*optarg == '\0' || *end != '\0' || port == 0 || port > UINT16_MAX) {
                return false;
            }
            config.port = (uint16_t)port;
            break;
        }
        case 'o':
            config.allowed_origin = optarg;
            break;
        case 'd':
            config.program_dir = optarg;
            break;
        default:
            return false;
        }
    }
    return optind == argc;
}

int main(int argc, char **argv)
{
    if (!parse_options(argc, argv)) {
        fprintf(stderr, "usage: %s [-l address] [-p port] [-o allowed-origin] [-d program-dir]\n",
                argv[0]);
        return EXIT_FAILURE;
    }
    signal(SIGPIPE, SIG_IGN);

    int listener = open_listener();
    if (listener == -1) {
        fprintf(stderr, "qnxbpf-bridge: cannot listen on %s:%u: %s\n", config.listen_address,
                (unsigned)config.port, strerror(errno));
        return EXIT_FAILURE;
    }
    printf("qnxbpf-bridge: http://%s:%u/api/state\n", config.listen_address,
           (unsigned)config.port);
    fflush(stdout);

    for (;;) {
        int fd = accept(listener, NULL, NULL);
        if (fd == -1) {
            /* For example EMFILE. Wait, so that the loop does not use a full core. */
            const struct timespec pause = { .tv_sec = 0, .tv_nsec = 10000000L };
            nanosleep(&pause, NULL);
            continue;
        }
        start_connection(fd);
    }
}
