#include "internal/decompiler_internal.h"
#include "internal/supervisor_internal.h"

#include <stdlib.h>
#include <string.h>

#if !defined(_WIN32)
#include <errno.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

typedef struct {
    int fd;
    char buffer[256];
    size_t have;
    size_t pos;
} socket_stream_t;

static uint64_t now_ms(void)
{
    struct timespec ts;

    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return 0u;
    }
    return (uint64_t)ts.tv_sec * 1000u + (uint64_t)ts.tv_nsec / 1000000u;
}

static uint32_t remaining_ms(uint64_t deadline)
{
    uint64_t now = now_ms();

    return now >= deadline ? 0u : (uint32_t)(deadline - now);
}

static retk_status_t socket_send(void *user, const char *bytes, size_t len,
                                 uint32_t timeout_ms)
{
    socket_stream_t *s = (socket_stream_t *)user;
    uint64_t deadline = now_ms() + timeout_ms;
    size_t done = 0;

    while (done < len) {
        struct pollfd pfd;
        ssize_t n;
        int ready;

        pfd.fd = s->fd;
        pfd.events = POLLOUT;
        pfd.revents = 0;
        ready = poll(&pfd, 1, (int)remaining_ms(deadline));
        if (ready == 0) {
            return RETK_E_TIMEOUT;
        }
        if (ready < 0) {
            if (errno == EINTR) {
                continue;
            }
            return RETK_E_IO;
        }
        n = send(s->fd, bytes + done, len - done, MSG_NOSIGNAL);
        if (n <= 0) {
            if (n < 0 && errno == EINTR) {
                continue;
            }
            return RETK_E_IO;
        }
        done += (size_t)n;
    }
    return RETK_OK;
}

static int newline_at(const char *bytes, size_t len)
{
    size_t i;

    for (i = 0; i < len; ++i) {
        if (bytes[i] == '\n') {
            return (int)i;
        }
    }
    return -1;
}

static retk_status_t socket_recv_line(void *user, char *line, size_t cap,
                                      uint32_t timeout_ms)
{
    socket_stream_t *s = (socket_stream_t *)user;
    uint64_t deadline = now_ms() + timeout_ms;
    size_t used = 0;

    if (cap == 0u) {
        return RETK_E_INVALID_ARGUMENT;
    }
    line[0] = '\0';
    for (;;) {
        ssize_t n;
        int nl;
        size_t chunk;

        if (s->pos == s->have) {
            struct pollfd pfd;
            int ready;

            pfd.fd = s->fd;
            pfd.events = POLLIN;
            pfd.revents = 0;
            ready = poll(&pfd, 1, (int)remaining_ms(deadline));
            if (ready == 0) {
                return RETK_E_TIMEOUT;
            }
            if (ready < 0) {
                if (errno == EINTR) {
                    continue;
                }
                return RETK_E_IO;
            }
            n = recv(s->fd, s->buffer, sizeof(s->buffer), 0);
            if (n <= 0) {
                if (n < 0 && errno == EINTR) {
                    continue;
                }
                return RETK_E_IO;
            }
            s->have = (size_t)n;
            s->pos = 0;
        }

        nl = newline_at(s->buffer + s->pos, s->have - s->pos);
        chunk = nl >= 0 ? (size_t)nl + 1u : s->have - s->pos;
        if (chunk > cap - 1u - used) {
            return RETK_E_IO;
        }
        memcpy(line + used, s->buffer + s->pos, chunk);
        used += chunk;
        s->pos += chunk;
        if (nl >= 0) {
            line[used] = '\0';
            return RETK_OK;
        }
    }
}

static retk_status_t socket_cancel(void *user)
{
    socket_stream_t *s = (socket_stream_t *)user;

    if (shutdown(s->fd, SHUT_RDWR) != 0 && errno != ENOTCONN) {
        return RETK_E_IO;
    }
    return RETK_OK;
}

static void socket_close(void *user)
{
    socket_stream_t *s = (socket_stream_t *)user;

    close(s->fd);
    free(s);
}

retk_status_t retk_unix_transport_create(const char *path, uint32_t timeout_ms,
                                         retk_sidecar_transport_t *out,
                                         void **out_transport_user,
                                         void **out_stream)
{
    retk_byte_stream_t stream;
    struct sockaddr_un addr;
    struct stat info;
    socket_stream_t *s;
    retk_status_t st;
    int fd;

    (void)timeout_ms;
    if (out == NULL || out_stream == NULL || out_transport_user == NULL ||
        path == NULL) {
        return RETK_E_INVALID_ARGUMENT;
    }
    memset(out, 0, sizeof(*out));
    *out_stream = NULL;
    *out_transport_user = NULL;
    if (strlen(path) + 1u > sizeof(addr.sun_path)) {
        return RETK_E_INVALID_ARGUMENT;
    }
    /* 0600 only: no group/other permission bits on the socket. */
    if (stat(path, &info) != 0 || (info.st_mode & 0077) != 0 ||
        !S_ISSOCK(info.st_mode)) {
        return RETK_E_PERMISSION;
    }

    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    strcpy(addr.sun_path, path);
    fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) {
        return RETK_E_IO;
    }
    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        close(fd);
        return RETK_E_IO;
    }
    s = (socket_stream_t *)calloc(1, sizeof(*s));
    if (s == NULL) {
        close(fd);
        return RETK_E_OUT_OF_MEMORY;
    }
    s->fd = fd;
    stream.send = socket_send;
    stream.recv_line = socket_recv_line;
    stream.cancel = socket_cancel;
    stream.close = socket_close;
    st = retk_stream_transport_create(&stream, s, out, out_transport_user);
    if (st != RETK_OK) {
        close(fd);
        free(s);
        return st;
    }
    *out_stream = s;
    return RETK_OK;
}

void retk_unix_stream_close(void *stream)
{
    socket_close(stream);
}
#else
retk_status_t retk_unix_transport_create(const char *path, uint32_t timeout_ms,
                                         retk_sidecar_transport_t *out,
                                         void **out_transport_user,
                                         void **out_stream)
{
    (void)path;
    (void)timeout_ms;
    if (out != NULL) {
        memset(out, 0, sizeof(*out));
    }
    if (out_stream != NULL) {
        *out_stream = NULL;
    }
    if (out_transport_user != NULL) {
        *out_transport_user = NULL;
    }
    /* AF_UNIX is the ADR transport; this build targets Windows and the socket
       transport is supplied by the host integration instead. */
    return RETK_E_UNSUPPORTED;
}

void retk_unix_stream_close(void *stream)
{
    (void)stream;
}
#endif
