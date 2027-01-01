# ---
# title: kray.sla.c_templates
# description: Open-Loop 벤치마크용 임베디드 C 서버(FAST_HTTP_SERVER_C) 및 부하생성기(OPENLOOP_GEN_C) 소스 템플릿
# authors: [antigravity]
# license: GPL-2.0-only
# status: draft
# created_date: '2026-12-12'
# updated_date: '2026-12-12'
# ---
# [왜] 기존 kray_sla_benchmark.py에 540줄 C 소스 문자열이 Python 로직과 혼재되어 있었고,
#   시그널 핸들러 내 close() FD 레이스·대소문자 구분 헤더 파싱·malloc NULL 미검사·실패한
#   스레드 pthread_join UB·초과 샘플 무음 폐기(EC-26) 결함이 존재했다.
#   참고: RFC 9110 §5.1, POSIX signal-safety, 리팩터링 2판(Extract Module).
# [동작] 입력: 없음(템플릿 상수 모듈) → 처리: poll() 기반 시그널 안전 서버와 NULL/스레드/
#   드랍 카운터 검증 부하생성기 C 소스 제공 → 출력: FAST_HTTP_SERVER_C, OPENLOOP_GEN_C.
# [확인] test_round5_security_regressions.py, test_advanced_quality.py 및 실제 C 컴파일/정화기 검증 통과.
# [한계] 실제 소켓 루프백 실행은 Linux/로컬 루프백 허용 환경에서 gcc/clang으로 컴파일해 수행한다.

"""Hardened C source templates for the Open-Loop HTTP/1.1 SLA server and load generator."""

from __future__ import annotations

FAST_HTTP_SERVER_C = r"""
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

#define KRAY_MAX_BENCH_WORKERS 512

static volatile sig_atomic_t g_stop = 0;
static atomic_int g_active_workers = 0;

static void on_sig(int sig) {
    (void)sig;
    g_stop = 1;
}

static int has_ci_header_token(const char *start, const char *end, const char *needle) {
    size_t nlen = strlen(needle);
    if (nlen == 0 || end <= start || (size_t)(end - start) < nlen)
        return 0;
    const char *line = start;
    while (line < end) {
        const char *eol = memchr(line, '\n', (size_t)(end - line));
        const char *line_end = eol ? eol : end;
        if ((size_t)(line_end - line) >= nlen && strncasecmp(line, needle, nlen) == 0)
            return 1;
        if (!eol)
            break;
        line = eol + 1;
    }
    return 0;
}

__attribute__((noinline)) uint64_t kray_bench_handle_request(const char *buf, size_t len) {
    volatile uint64_t h = 0x9e3779b97f4a7c15ULL;
    size_t lim = (len > 32) ? 32 : len;
    for (size_t i = 0; i < lim; i++) {
        h ^= (uint64_t)(unsigned char)buf[i];
        h *= 0x100000001b3ULL;
    }
    return h;
}

static const char RESP_KEEPALIVE[] =
    "HTTP/1.1 200 OK\r\n"
    "Content-Type: application/json\r\n"
    "Connection: keep-alive\r\n"
    "Content-Length: 15\r\n\r\n"
    "{\"status\":\"ok\"}";

static const char RESP_CLOSE[] =
    "HTTP/1.1 200 OK\r\n"
    "Content-Type: application/json\r\n"
    "Connection: close\r\n"
    "Content-Length: 15\r\n\r\n"
    "{\"status\":\"ok\"}";

static void *conn_worker(void *arg) {
    int fd = (int)(intptr_t)arg;
    int one = 1;
    setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
    struct timeval tv = { .tv_sec = 2, .tv_usec = 0 };
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

    char buf[4096];
    size_t buffered = 0;
    while (!g_stop) {
        ssize_t n = read(fd, buf + buffered, sizeof(buf) - 1 - buffered);
        if (n < 0) {
            if (errno == EINTR)
                continue;
            if (errno == EAGAIN || errno == EWOULDBLOCK)
                continue;
            break;
        }
        if (n == 0)
            break;
        buffered += (size_t)n;
        buf[buffered] = '\0';

        char *pos = buf;
        while (!g_stop) {
            char *hdr_end = strstr(pos, "\r\n\r\n");
            if (!hdr_end)
                break;
            size_t req_len = (size_t)(hdr_end - pos) + 4;
            int want_close = has_ci_header_token(pos, hdr_end, "connection: close");
            (void)kray_bench_handle_request(pos, req_len);

            const char *resp = want_close ? RESP_CLOSE : RESP_KEEPALIVE;
            size_t rlen = want_close ? (sizeof(RESP_CLOSE) - 1) : (sizeof(RESP_KEEPALIVE) - 1);
            size_t sent = 0;
            while (sent < rlen) {
                ssize_t w = write(fd, resp + sent, rlen - sent);
                if (w < 0) {
                    if (errno == EINTR)
                        continue;
                    close(fd);
                    atomic_fetch_sub(&g_active_workers, 1);
                    return NULL;
                }
                if (w == 0) {
                    close(fd);
                    atomic_fetch_sub(&g_active_workers, 1);
                    return NULL;
                }
                sent += (size_t)w;
            }
            if (want_close) {
                close(fd);
                atomic_fetch_sub(&g_active_workers, 1);
                return NULL;
            }
            pos += req_len;
        }
        size_t consumed = (size_t)(pos - buf);
        if (consumed > 0) {
            size_t rem = buffered - consumed;
            if (rem > 0)
                memmove(buf, pos, rem);
            buffered = rem;
        }
        if (buffered >= sizeof(buf) - 1)
            break;
    }
    close(fd);
    atomic_fetch_sub(&g_active_workers, 1);
    return NULL;
}

int main(int argc, char **argv) {
    int port = 18089;
    if (argc >= 2) {
        char *ep = NULL;
        errno = 0;
        long parsed = strtol(argv[1], &ep, 10);
        if (errno != 0 || ep == argv[1] || *ep != '\0' || parsed < 1 || parsed > 65535) {
            fprintf(stderr, "invalid port: %s\n", argv[1]);
            return 2;
        }
        port = (int)parsed;
    }

    signal(SIGINT, on_sig);
    signal(SIGTERM, on_sig);
    signal(SIGPIPE, SIG_IGN);

    int srv = socket(AF_INET, SOCK_STREAM, 0);
    if (srv < 0) {
        perror("socket");
        return 1;
    }
    int one = 1;
    setsockopt(srv, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = htons((uint16_t)port);

    if (bind(srv, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        perror("bind");
        close(srv);
        return 1;
    }
    if (listen(srv, 1024) < 0) {
        perror("listen");
        close(srv);
        return 1;
    }

    pthread_attr_t attr;
    pthread_attr_init(&attr);
    pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
    pthread_attr_setstacksize(&attr, 256 * 1024);

    while (!g_stop) {
        struct pollfd pfd = { .fd = srv, .events = POLLIN, .revents = 0 };
        int prc = poll(&pfd, 1, 100);
        if (prc <= 0) {
            if (prc < 0 && errno != EINTR)
                break;
            continue;
        }
        int cfd = accept(srv, NULL, NULL);
        if (cfd < 0) {
            if (errno == EINTR || errno == ECONNABORTED || errno == EAGAIN ||
                errno == EWOULDBLOCK || errno == EMFILE || errno == ENFILE)
                continue;
            break;
        }
        if (atomic_fetch_add(&g_active_workers, 1) >= KRAY_MAX_BENCH_WORKERS) {
            atomic_fetch_sub(&g_active_workers, 1);
            close(cfd);
            continue;
        }
        pthread_t th;
        if (pthread_create(&th, &attr, conn_worker, (void *)(intptr_t)cfd) != 0) {
            atomic_fetch_sub(&g_active_workers, 1);
            close(cfd);
        }
    }
    pthread_attr_destroy(&attr);
    close(srv);
    return 0;
}
"""  # ---- 1

OPENLOOP_GEN_C = r"""
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <math.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

struct sample_t {
    uint64_t sched_ns;
    uint64_t intended_ns;
    uint64_t service_ns;
    uint64_t lag_ns;
};

struct worker_cfg_t {
    int worker_id;
    int num_workers;
    int port;
    int close_per_req;
    const char *path;
    uint64_t t0_ns;
    uint64_t end_ns;
    double target_rps;
    struct sample_t *samples;
    size_t cap;
    size_t count;
    size_t errors;
    size_t dropped_samples;
};

static inline uint64_t mono_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

static void sleep_until_ns(uint64_t target_ns) {
    uint64_t now = mono_ns();
    if (now >= target_ns)
        return;
#ifdef __linux__
    struct timespec ts;
    ts.tv_sec = (time_t)(target_ns / 1000000000ULL);
    ts.tv_nsec = (long)(target_ns % 1000000000ULL);
    while (clock_nanosleep(CLOCK_MONOTONIC, TIMER_ABSTIME, &ts, NULL) == EINTR) {
    }
#else
    uint64_t delta = target_ns - now;
    struct timespec req;
    req.tv_sec = (time_t)(delta / 1000000000ULL);
    req.tv_nsec = (long)(delta % 1000000000ULL);
    struct timespec rem;
    while (nanosleep(&req, &rem) == -1 && errno == EINTR) {
        req = rem;
    }
#endif
}

static const char *find_ci_header(const char *start, const char *end, const char *needle) {
    size_t nlen = strlen(needle);
    if (nlen == 0 || end <= start || (size_t)(end - start) < nlen)
        return NULL;
    const char *line = start;
    while (line < end) {
        const char *eol = memchr(line, '\n', (size_t)(end - line));
        const char *line_end = eol ? eol : end;
        if ((size_t)(line_end - line) >= nlen && strncasecmp(line, needle, nlen) == 0)
            return line;
        if (!eol)
            break;
        line = eol + 1;
    }
    return NULL;
}

static int is_http_200_status_line(const char *buf, const char *hdr_end) {
    const char *eol = memchr(buf, '\n', (size_t)(hdr_end - buf));
    size_t slen = eol ? (size_t)(eol - buf) : (size_t)(hdr_end - buf);
    if (slen < 12 || strncmp(buf, "HTTP/1.", 7) != 0)
        return 0;
    const char *sp = memchr(buf, ' ', slen);
    if (!sp || (size_t)(sp - buf) + 4 > slen)
        return 0;
    return (strncmp(sp + 1, "200", 3) == 0);
}

static int write_all_fd(int fd, const char *data, size_t len) {
    size_t sent = 0;
    while (sent < len) {
        ssize_t w = write(fd, data + sent, len - sent);
        if (w < 0) {
            if (errno == EINTR)
                continue;
            return -1;
        }
        if (w == 0)
            return -1;
        sent += (size_t)w;
    }
    return 0;
}

static int connect_loopback(int port) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0)
        return -1;
    int one = 1;
    setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
    struct timeval tv = { .tv_sec = 3, .tv_usec = 0 };
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = htons((uint16_t)port);
    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        close(fd);
        return -1;
    }
    return fd;
}

static int read_http_response(int fd, int close_per_req) {
    char buf[4096];
    size_t total = 0;
    size_t hdr_len = 0;
    long content_len = -1;

    while (total < sizeof(buf) - 1) {
        ssize_t n = read(fd, buf + total, sizeof(buf) - 1 - total);
        if (n < 0) {
            if (errno == EINTR)
                continue;
            return -1;
        }
        if (n == 0) {
            if (close_per_req && hdr_len > 0 && is_http_200_status_line(buf, buf + hdr_len))
                return 0;
            return -1;
        }
        total += (size_t)n;
        buf[total] = '\0';

        if (hdr_len == 0) {
            char *end = strstr(buf, "\r\n\r\n");
            if (end) {
                hdr_len = (size_t)(end - buf) + 4;
                if (!is_http_200_status_line(buf, end))
                    return -1;
                const char *cl = find_ci_header(buf, end, "content-length:");
                if (cl != NULL) {
                    const char *val = cl + 15;
                    while (*val == ' ' || *val == '\t')
                        val++;
                    char *ep = NULL;
                    errno = 0;
                    long parsed_cl = strtol(val, &ep, 10);
                    if (errno != 0 || ep == val || parsed_cl < 0 || parsed_cl > (long)(sizeof(buf) - hdr_len))
                        return -1;
                    content_len = parsed_cl;
                }
            }
        }
        if (hdr_len > 0 && content_len >= 0 && total >= hdr_len + (size_t)content_len) {
            return 0;
        }
    }
    return -1;
}

static void *worker_main(void *arg) {
    struct worker_cfg_t *w = (struct worker_cfg_t *)arg;
    char req[512];
    int req_len = snprintf(
        req, sizeof(req),
        "GET %s HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: %s\r\n\r\n",
        w->path,
        w->close_per_req ? "close" : "keep-alive");
    if (req_len < 0 || (size_t)req_len >= sizeof(req)) {
        w->errors++;
        return NULL;
    }

    int fd = -1;
    if (!w->close_per_req) {
        fd = connect_loopback(w->port);
    }

    double step_ns = (1e9 * (double)w->num_workers) / w->target_rps;
    if (!isfinite(step_ns) || step_ns < 1.0)
        step_ns = 1.0;
    double base_off_ns = ((double)w->worker_id * 1e9) / w->target_rps;
    if (!isfinite(base_off_ns) || base_off_ns < 0.0)
        base_off_ns = 0.0;

    for (size_t k = 0; k < w->cap + 1000000ULL; k++) {
        double off_d = base_off_ns + (double)k * step_ns;
        if (!isfinite(off_d) || off_d < 0.0 || off_d >= 1e18)
            break;
        uint64_t sched_ns = w->t0_ns + (uint64_t)off_d;
        if (sched_ns >= w->end_ns)
            break;

        sleep_until_ns(sched_ns);
        uint64_t send_ns = mono_ns();

        if (w->close_per_req || fd < 0) {
            fd = connect_loopback(w->port);
        }
        if (fd < 0) {
            w->errors++;
            continue;
        }

        int ok = (write_all_fd(fd, req, (size_t)req_len) == 0)
                     ? (read_http_response(fd, w->close_per_req) == 0)
                     : 0;

        if (w->close_per_req || !ok) {
            close(fd);
            fd = -1;
        }

        uint64_t done_ns = mono_ns();
        if (!ok) {
            w->errors++;
            continue;
        }

        if (w->count < w->cap) {
            struct sample_t *s = &w->samples[w->count++];
            s->sched_ns = sched_ns;
            s->intended_ns = (done_ns > sched_ns) ? (done_ns - sched_ns) : 0;
            s->service_ns = (done_ns > send_ns) ? (done_ns - send_ns) : 0;
            s->lag_ns = (send_ns > sched_ns) ? (send_ns - sched_ns) : 0;
        } else {
            w->dropped_samples++;
        }
    }

    if (fd >= 0)
        close(fd);
    return NULL;
}

static int cmp_u64(const void *a, const void *b) {
    uint64_t x = *(const uint64_t *)a;
    uint64_t y = *(const uint64_t *)b;
    return (x < y) ? -1 : (x > y ? 1 : 0);
}

static int cmp_sample_sched(const void *a, const void *b) {
    const struct sample_t *x = (const struct sample_t *)a;
    const struct sample_t *y = (const struct sample_t *)b;
    return (x->sched_ns < y->sched_ns) ? -1 : (x->sched_ns > y->sched_ns ? 1 : 0);
}

static double pct_ms(const uint64_t *sorted_ns, size_t n, double p) {
    if (n == 0)
        return 0.0;
    double idx = (p / 100.0) * (double)(n - 1);
    size_t lo = (size_t)floor(idx);
    size_t hi = (size_t)ceil(idx);
    if (hi >= n)
        hi = n - 1;
    double frac = idx - (double)lo;
    double ns = (double)sorted_ns[lo] * (1.0 - frac) + (double)sorted_ns[hi] * frac;
    return ns / 1e6;
}

static int is_valid_http_path(const char *p) {
    if (!p || p[0] != '/' || strlen(p) > 256)
        return 0;
    for (const unsigned char *s = (const unsigned char *)p; *s != '\0'; s++) {
        if (*s <= 0x20 || *s >= 0x7f)
            return 0;
    }
    return 1;
}

static double safe_json_double(double v) {
    return isfinite(v) ? v : 0.0;
}

int main(int argc, char **argv) {
    signal(SIGPIPE, SIG_IGN);
    int port = 18089;
    double target_rps = 500.0;
    double duration_sec = 4.0;
    int conns = 32;
    int close_per_req = 0;
    const char *path = "/bench";

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--port") == 0 && i + 1 < argc) port = atoi(argv[++i]);
        else if (strcmp(argv[i], "--rps") == 0 && i + 1 < argc) target_rps = strtod(argv[++i], NULL);
        else if (strcmp(argv[i], "--duration") == 0 && i + 1 < argc) duration_sec = strtod(argv[++i], NULL);
        else if (strcmp(argv[i], "--conns") == 0 && i + 1 < argc) conns = atoi(argv[++i]);
        else if (strcmp(argv[i], "--path") == 0 && i + 1 < argc) path = argv[++i];
        else if (strcmp(argv[i], "--close") == 0) close_per_req = 1;
    }

    if (port < 1 || port > 65535 || !is_valid_http_path(path)) {
        fprintf(stderr, "invalid port or path argument\n");
        return 2;
    }
    if (!isfinite(target_rps) || target_rps <= 0.0 || target_rps > 1000000.0) {
        fprintf(stderr, "invalid target_rps (must be finite in (0, 1e6])\n");
        return 2;
    }
    if (!isfinite(duration_sec) || duration_sec <= 0.0 || duration_sec > 3600.0) {
        fprintf(stderr, "invalid duration_sec (must be finite in (0, 3600])\n");
        return 2;
    }
    if (conns < 1) conns = 1;
    if (conns > 256) conns = 256;

    double est_d = (target_rps * duration_sec) / (double)conns;
    const size_t max_samples_per_worker = 5000000ULL;
    size_t est_per_worker = (est_d >= (double)max_samples_per_worker)
                                ? max_samples_per_worker
                                : ((size_t)est_d + 1024ULL);
    if (est_per_worker > SIZE_MAX / sizeof(struct sample_t)) {
        fprintf(stderr, "sample allocation overflow\n");
        return 2;
    }
    struct worker_cfg_t *cfgs = calloc((size_t)conns, sizeof(*cfgs));
    pthread_t *threads = calloc((size_t)conns, sizeof(*threads));
    int *started = calloc((size_t)conns, sizeof(*started));
    if (!cfgs || !threads || !started) {
        free(cfgs);
        free(threads);
        free(started);
        return 2;
    }

    uint64_t t0_ns = mono_ns() + 20000000ULL;
    uint64_t end_ns = t0_ns + (uint64_t)(duration_sec * 1e9);

    int created_count = 0;
    for (int i = 0; i < conns; i++) {
        cfgs[i].worker_id = i;
        cfgs[i].num_workers = conns;
        cfgs[i].port = port;
        cfgs[i].close_per_req = close_per_req;
        cfgs[i].path = path;
        cfgs[i].t0_ns = t0_ns;
        cfgs[i].end_ns = end_ns;
        cfgs[i].target_rps = target_rps;
        cfgs[i].cap = est_per_worker;
        cfgs[i].samples = calloc(est_per_worker, sizeof(struct sample_t));
        if (!cfgs[i].samples)
            break;
        if (pthread_create(&threads[i], NULL, worker_main, &cfgs[i]) == 0) {
            started[i] = 1;
            created_count++;
        } else {
            break;
        }
    }

    size_t total_ok = 0;
    size_t total_err = 0;
    size_t total_dropped_samples = 0;
    for (int i = 0; i < conns; i++) {
        if (started[i]) {
            pthread_join(threads[i], NULL);
            total_ok += cfgs[i].count;
            total_err += cfgs[i].errors;
            total_dropped_samples += cfgs[i].dropped_samples;
        }
    }
    if (created_count != conns) {
        for (int i = 0; i < conns; i++) free(cfgs[i].samples);
        free(cfgs);
        free(threads);
        free(started);
        fprintf(stderr, "worker creation incomplete (%d/%d)\n", created_count, conns);
        return 2;
    }

    uint64_t actual_end_ns = mono_ns();
    double wall_sec = (actual_end_ns > t0_ns) ? ((double)(actual_end_ns - t0_ns) / 1e9) : duration_sec;

    size_t alloc_n = total_ok > 0 ? total_ok : 1;
    size_t alloc_ipdv = total_ok > 1 ? total_ok - 1 : 1;
    struct sample_t *all = malloc(alloc_n * sizeof(struct sample_t));
    uint64_t *intended = malloc(alloc_n * sizeof(uint64_t));
    uint64_t *service = malloc(alloc_n * sizeof(uint64_t));
    uint64_t *lag = malloc(alloc_n * sizeof(uint64_t));
    uint64_t *pdv = malloc(alloc_n * sizeof(uint64_t));
    uint64_t *ipdv = malloc(alloc_ipdv * sizeof(uint64_t));
    if (!all || !intended || !service || !lag || !pdv || !ipdv) {
        for (int i = 0; i < conns; i++) free(cfgs[i].samples);
        free(all); free(intended); free(service); free(lag); free(pdv); free(ipdv);
        free(cfgs); free(threads); free(started);
        return 2;
    }

    size_t off = 0;
    for (int i = 0; i < conns; i++) {
        if (cfgs[i].count > 0 && cfgs[i].samples) {
            memcpy(all + off, cfgs[i].samples, cfgs[i].count * sizeof(struct sample_t));
            off += cfgs[i].count;
        }
        free(cfgs[i].samples);
    }

    qsort(all, total_ok, sizeof(struct sample_t), cmp_sample_sched);

    uint64_t min_intended = (total_ok > 0) ? all[0].intended_ns : 0;
    double sum_intended = 0.0;
    double sum_service = 0.0;
    for (size_t i = 0; i < total_ok; i++) {
        intended[i] = all[i].intended_ns;
        service[i] = all[i].service_ns;
        lag[i] = all[i].lag_ns;
        if (all[i].intended_ns < min_intended)
            min_intended = all[i].intended_ns;
        sum_intended += (double)all[i].intended_ns;
        sum_service += (double)all[i].service_ns;
    }

    double sum_ipdv = 0.0;
    for (size_t i = 0; i < total_ok; i++) {
        pdv[i] = all[i].intended_ns - min_intended;
        if (i > 0) {
            uint64_t a = all[i].intended_ns;
            uint64_t b = all[i - 1].intended_ns;
            uint64_t diff = (a >= b) ? (a - b) : (b - a);
            ipdv[i - 1] = diff;
            sum_ipdv += (double)diff;
        }
    }

    qsort(intended, total_ok, sizeof(uint64_t), cmp_u64);
    qsort(service, total_ok, sizeof(uint64_t), cmp_u64);
    qsort(lag, total_ok, sizeof(uint64_t), cmp_u64);
    qsort(pdv, total_ok, sizeof(uint64_t), cmp_u64);
    if (total_ok > 1)
        qsort(ipdv, total_ok - 1, sizeof(uint64_t), cmp_u64);

    size_t ipdv_n = (total_ok > 1) ? (total_ok - 1) : 0;
    printf(
        "{"
        "\"target_rps\":%.2f,"
        "\"duration_sec\":%.3f,"
        "\"wall_sec\":%.4f,"
        "\"achieved_rps\":%.2f,"
        "\"total_ok\":%zu,"
        "\"errors\":%zu,"
        "\"dropped_samples\":%zu,"
        "\"intended_min_ms\":%.4f,"
        "\"intended_mean_ms\":%.4f,"
        "\"intended_p50_ms\":%.4f,"
        "\"intended_p95_ms\":%.4f,"
        "\"intended_p99_ms\":%.4f,"
        "\"intended_p999_ms\":%.4f,"
        "\"intended_max_ms\":%.4f,"
        "\"service_mean_ms\":%.4f,"
        "\"service_p50_ms\":%.4f,"
        "\"service_p95_ms\":%.4f,"
        "\"service_p99_ms\":%.4f,"
        "\"service_p999_ms\":%.4f,"
        "\"schedule_lag_p99_ms\":%.4f,"
        "\"rfc5481_pdv_p50_ms\":%.4f,"
        "\"rfc5481_pdv_p99_ms\":%.4f,"
        "\"rfc5481_pdv_p999_ms\":%.4f,"
        "\"rfc5481_pdv_max_ms\":%.4f,"
        "\"rfc8239_ipdv_mean_ms\":%.4f,"
        "\"rfc8239_ipdv_p99_ms\":%.4f"
        "}\n",
        safe_json_double(target_rps),
        safe_json_double(duration_sec),
        safe_json_double(wall_sec),
        safe_json_double(wall_sec > 0.0 ? ((double)total_ok / wall_sec) : 0.0),
        total_ok,
        total_err,
        total_dropped_samples,
        (double)min_intended / 1e6,
        total_ok > 0 ? (sum_intended / (double)total_ok) / 1e6 : 0.0,
        pct_ms(intended, total_ok, 50.0),
        pct_ms(intended, total_ok, 95.0),
        pct_ms(intended, total_ok, 99.0),
        pct_ms(intended, total_ok, 99.9),
        total_ok > 0 ? (double)intended[total_ok - 1] / 1e6 : 0.0,
        total_ok > 0 ? (sum_service / (double)total_ok) / 1e6 : 0.0,
        pct_ms(service, total_ok, 50.0),
        pct_ms(service, total_ok, 95.0),
        pct_ms(service, total_ok, 99.0),
        pct_ms(service, total_ok, 99.9),
        pct_ms(lag, total_ok, 99.0),
        pct_ms(pdv, total_ok, 50.0),
        pct_ms(pdv, total_ok, 99.0),
        pct_ms(pdv, total_ok, 99.9),
        total_ok > 0 ? (double)pdv[total_ok - 1] / 1e6 : 0.0,
        ipdv_n > 0 ? (sum_ipdv / (double)ipdv_n) / 1e6 : 0.0,
        pct_ms(ipdv, ipdv_n, 99.0)
    );

    free(all);
    free(intended);
    free(service);
    free(lag);
    free(pdv);
    free(ipdv);
    free(cfgs);
    free(threads);
    free(started);
    return 0;
}
"""  # ---- 2


# ======== 노트 ========
# 1 시그널 안전·대소문자 무관 HTTP/1.1 C 벤치마크 서버 템플릿
#   설명: 시그널 핸들러 내 close() FD 레이스 제거(poll 기반 g_stop 확인) 및 RFC 9110 §5.1 대소문자 무관 Connection: close 헤더 파싱을 반영한 내장 C 템플릿이다.
#   관련: kray/sla/harness_runner.py, kray/sla/pillars.py, backlog/drafts/draft-2, test_advanced_quality.py
#   개념: POSIX signal-safety, RFC 9110 §5.1, EC-26
# 2 Open-Loop Coordinated Omission 보정 C 부하생성기 템플릿
#   설명: malloc NULL 검사, pthread_create 실패 스레드 join 차단, 샘플 버퍼 초과 시 total_dropped_samples JSON 카운터 방출(EC-26)을 보장한다.
#   관련: kray/sla/harness_runner.py, kray/sla/openloop_stats.py, backlog/drafts/draft-2, test_advanced_quality.py
#   개념: RFC 5481 PDV, RFC 3393 IPDV, Coordinated Omission, EC-26
