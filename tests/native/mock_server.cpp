/*
 * mock_server.cpp — Multi-Threaded C++ TCP Server with Worker Thread Pool Handoff
 * Built with: clang++ -std=c++17 -g -O0 -fno-inline -fno-omit-frame-pointer -pthread mock_server.cpp -ldl -o mock_server
 * Demonstrates:
 *   1. I/O Thread (TID A): Socket recv -> parse_http_request -> validate_auth_header (dlopen libcrypto_mock.so)
 *   2. Condition Variable Handoff (TID A -> TID B): std::condition_variable::notify_one()
 *   3. Worker Thread (TID B): execute_storage_query (18ms baseline bottleneck vs 1.2ms --fast-storage) -> format_http_response -> send
 */

#include <arpa/inet.h>
#include <cerrno>
#include <csignal>
#include <dlfcn.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <pthread.h>
#include <sched.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <unistd.h>

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <mutex>
#include <queue>
#include <string>
#include <thread>

using VerifyTokenFn = int (*)(const char *);

struct RequestTask {
    int client_fd;
    std::string raw_request;
    bool fast_storage;
};

static std::mutex g_queue_mtx;
static std::condition_variable g_queue_cv;
static std::queue<RequestTask> g_task_queue;
static pthread_mutex_t g_handoff_futex_mtx = PTHREAD_MUTEX_INITIALIZER;
static std::atomic<int> g_next_recv_stall_ms{0};
static bool g_shutdown = false;
static VerifyTokenFn g_verify_fn = nullptr;

static void pin_current_thread_to_cpu(int cpu_id) {
#ifdef __linux__
    long num_cpus = ::sysconf(_SC_NPROCESSORS_ONLN);
    if (num_cpus > 1) {
        cpu_set_t cpuset;
        CPU_ZERO(&cpuset);
        CPU_SET(cpu_id % static_cast<int>(num_cpus), &cpuset);
        (void)::pthread_setaffinity_np(::pthread_self(), sizeof(cpu_set_t), &cpuset);
    }
#else
    (void)cpu_id;
#endif
}

static constexpr size_t kMaxTaskQueueSize = 256;

static bool send_all_fd(int fd, const char *data, size_t len) {
    size_t sent = 0;
    while (sent < len) {
        ssize_t written = ::send(fd, data + sent, len - sent, 0);
        if (written < 0) {
            if (errno == EINTR) {
                continue;
            }
            return false;
        }
        if (written == 0) {
            return false;
        }
        sent += static_cast<size_t>(written);
    }
    return true;
}

static void perform_sync_wal_block_io(uint64_t seed) {
    void *aligned_buf = nullptr;
    if (::posix_memalign(&aligned_buf, 4096, 4096) != 0 || !aligned_buf) {
        return;
    }
    std::memset(aligned_buf, static_cast<int>(seed & 0xff), 4096);
    std::string wal_path = "/tmp/.kray_wal_sync_" + std::to_string(static_cast<long>(::getpid())) + ".bin";
    int flags = O_CREAT | O_RDWR | O_SYNC | O_NOFOLLOW;
#ifdef O_DIRECT
    int fd = ::open(wal_path.c_str(), flags | O_DIRECT, 0600);
    if (fd < 0) {
        fd = ::open(wal_path.c_str(), flags, 0600);
    }
#else
    int fd = ::open(wal_path.c_str(), flags, 0600);
#endif
    if (fd >= 0) {
        off_t offset = static_cast<off_t>((seed & 0x0f) * 4096);
        (void)::pwrite(fd, aligned_buf, 4096, offset);
        (void)::fsync(fd);
        ::close(fd);
        ::unlink(wal_path.c_str());
    }
    std::free(aligned_buf);
}

__attribute__((noinline)) std::string parse_http_request(const char *buf, size_t len) {
    if (!buf || len == 0) {
        return "";
    }
    std::string req(buf, len);
    volatile uint64_t checksum = 0;
    for (char c : req) {
        checksum = (checksum * 31) + static_cast<unsigned char>(c);
    }
    (void)checksum;
    return req;
}

__attribute__((noinline)) bool validate_auth_header(const std::string &req) {
    const char *token = "Bearer tok_1234567890_ebpf_tracer";
    if (req.find("Authorization:") != std::string::npos) {
        token = req.c_str();
    }
    if (g_verify_fn) {
        return g_verify_fn(token) != 0;
    }
    return true;
}

__attribute__((noinline)) std::string execute_storage_query(const std::string &query_key, bool fast_storage) {
    /*
     * PRIMARY BOTTLENECK SUSPECT (Baseline ~12.0ms vs Fast Mode ~1.2ms)
     * Supports workload-specific kernel modes via query_key:
     *   - "fsync" / "disk" / "storage_io_sync": real O_DIRECT|O_SYNC block I/O
     *   - "mid_fn_preempt": voluntary off-CPU sleep + sched_yield inside L7 function
     *   - default / "redos" / "pure_alu": deterministic On-CPU ALU loop
     */
    const bool need_disk_io = (query_key.find("fsync") != std::string::npos ||
                               query_key.find("disk") != std::string::npos ||
                               query_key.find("storage_io_sync") != std::string::npos);
    const bool need_preempt = (query_key.find("mid_fn_preempt") != std::string::npos);

    volatile uint64_t rows_scanned = 0;
    if (need_disk_io) {
        perform_sync_wal_block_io(static_cast<uint64_t>(query_key.size()) ^ 0x5a5aULL);
    }
    if (need_preempt) {
        std::this_thread::sleep_for(std::chrono::milliseconds(12));
        ::sched_yield();
    }
    if (query_key.find("core_migrat") != std::string::npos) {
        pin_current_thread_to_cpu(0);
        std::this_thread::sleep_for(std::chrono::milliseconds(2));
        pin_current_thread_to_cpu(2);
        std::this_thread::sleep_for(std::chrono::milliseconds(2));
        pin_current_thread_to_cpu(1);
    }

    uint64_t alu_iters = (query_key.find("normal") != std::string::npos)
                             ? 5000ULL
                             : (fast_storage ? 400000ULL : 5500000ULL);
    for (uint64_t i = 0; i < alu_iters; ++i) {
        rows_scanned ^= (i * 0x100000001B3ULL) + query_key.size();
        rows_scanned = (rows_scanned << 7) | (rows_scanned >> 57);
    }

    std::string payload = "{\"status\":\"ok\",\"rows\":" + std::to_string(rows_scanned & 0xff);
    if (query_key.find("large_mtu") != std::string::npos ||
        query_key.find("skb_copy") != std::string::npos) {
        payload += ",\"blob\":\"" + std::string(32768, 'X') + "\"";
    } else if (query_key.find("slow_consumer") != std::string::npos ||
               query_key.find("sndbuf") != std::string::npos) {
        payload += ",\"blob\":\"" + std::string(524288, 'S') + "\"";
    }
    payload += "}";
    return payload;
}

__attribute__((noinline)) std::string format_http_response(const std::string &payload) {
    std::string header =
        "HTTP/1.1 200 OK\r\n"
        "Content-Type: application/json\r\n"
        "Connection: close\r\n"
        "Content-Length: " +
        std::to_string(payload.size()) + "\r\n\r\n";
    return header + payload;
}

static void worker_thread_loop() {
    pin_current_thread_to_cpu(1);
    while (true) {
        RequestTask task{-1, "", false};
        {
            std::unique_lock<std::mutex> lk(g_queue_mtx);
            g_queue_cv.wait(lk, [] { return !g_task_queue.empty() || g_shutdown; });
            if (g_shutdown && g_task_queue.empty()) {
                return;
            }
            task = g_task_queue.front();
            g_task_queue.pop();
        }

        /* Acquire and release contended futex lock so sys_enter_futex(FUTEX_WAIT)
         * and waker->worker handoff lock_wait_ns are authentically recorded in L6. */
        ::pthread_mutex_lock(&g_handoff_futex_mtx);
        ::pthread_mutex_unlock(&g_handoff_futex_mtx);

        std::string db_result = execute_storage_query(task.raw_request, task.fast_storage);
        std::string http_resp = format_http_response(db_result);
        if (task.client_fd >= 0) {
            if (task.raw_request.find("nagle") != std::string::npos ||
                task.raw_request.find("cork") != std::string::npos) {
#ifdef TCP_CORK
                int one = 1;
                int zero = 0;
                ::setsockopt(task.client_fd, IPPROTO_TCP, TCP_CORK, &one, sizeof(one));
                (void)send_all_fd(task.client_fd, http_resp.data(), http_resp.size());
                ::usleep(12000);
                ::setsockopt(task.client_fd, IPPROTO_TCP, TCP_CORK, &zero, sizeof(zero));
#else
                (void)send_all_fd(task.client_fd, http_resp.data(), http_resp.size());
#endif
            } else if (task.raw_request.find("slow_consumer") != std::string::npos ||
                       task.raw_request.find("sndbuf") != std::string::npos) {
                /* Shrink SO_SNDBUF to minimum (4096B) and perform a real blocking
                 * 512KB send() so the kernel fills sk_sndbuf and blocks inside
                 * tcp_sendmsg_locked -> sk_stream_wait_memory() until the slow
                 * consumer drains its receive window. */
                int sndbuf = 4096;
                ::setsockopt(task.client_fd, SOL_SOCKET, SO_SNDBUF, &sndbuf, sizeof(sndbuf));
                (void)send_all_fd(task.client_fd, http_resp.data(), http_resp.size());
            } else {
                (void)send_all_fd(task.client_fd, http_resp.data(), http_resp.size());
            }
            ::close(task.client_fd);
        }
    }
}

static void trigger_loopback_followup(int port) {
    std::thread([port]() {
        ::usleep(5000);
        int fd = ::socket(AF_INET, SOCK_STREAM, 0);
        if (fd < 0) return;
        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        addr.sin_port = htons(static_cast<uint16_t>(port));
        if (::connect(fd, reinterpret_cast<sockaddr *>(&addr), sizeof(addr)) == 0) {
            const char *req = "GET /compute?input=rcvbuf_followup HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n";
            (void)::send(fd, req, std::strlen(req), 0);
            char rbuf[512];
            (void)::recv(fd, rbuf, sizeof(rbuf), 0);
        }
        ::close(fd);
    }).detach();
}

int main(int argc, char **argv) {
    ::signal(SIGPIPE, SIG_IGN);
    int port = 8080;
    bool fast_storage = false;
    bool run_once = false;

    for (int i = 1; i < argc; ++i) {
        std::string arg = argv[i];
        if (arg == "--port" && i + 1 < argc) {
            int parsed = std::atoi(argv[++i]);
            if (parsed < 1 || parsed > 65535) {
                std::fprintf(stderr, "invalid --port: %d\n", parsed);
                return 2;
            }
            port = parsed;
        } else if (arg == "--fast-storage" || arg == "--fast-mode") {
            fast_storage = true;
        } else if (arg == "--once") {
            run_once = true;
        } else if (!arg.empty() && arg[0] >= '0' && arg[0] <= '9') {
            int parsed_port = std::atoi(arg.c_str());
            if (parsed_port > 0 && parsed_port <= 65535) {
                port = parsed_port;
            }
        }
    }

    pin_current_thread_to_cpu(0);

    void *lib_handle = nullptr;
    if (argc > 0 && argv[0]) {
        std::string bin_path(argv[0]);
        auto slash_pos = bin_path.find_last_of('/');
        if (slash_pos != std::string::npos) {
            std::string sibling_so = bin_path.substr(0, slash_pos + 1) + "libcrypto_mock.so";
            lib_handle = ::dlopen(sibling_so.c_str(), RTLD_NOW);
        }
    }
    if (!lib_handle) {
        lib_handle = ::dlopen("./libcrypto_mock.so", RTLD_NOW);
    }
    if (lib_handle) {
        g_verify_fn = reinterpret_cast<VerifyTokenFn>(::dlsym(lib_handle, "verify_request_token"));
    }

    int srv_fd = ::socket(AF_INET, SOCK_STREAM, 0);
    if (srv_fd < 0) {
        std::perror("socket");
        return 1;
    }

    int opt = 1;
    ::setsockopt(srv_fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = htons(static_cast<uint16_t>(port));

    if (::bind(srv_fd, reinterpret_cast<sockaddr *>(&addr), sizeof(addr)) < 0) {
        std::perror("bind");
        ::close(srv_fd);
        return 1;
    }
    if (::listen(srv_fd, 64) < 0) {
        std::perror("listen");
        ::close(srv_fd);
        return 1;
    }

    std::thread worker(worker_thread_loop);

    while (true) {
        sockaddr_in cli_addr{};
        socklen_t cli_len = sizeof(cli_addr);
        int cli_fd = ::accept(srv_fd, reinterpret_cast<sockaddr *>(&cli_addr), &cli_len);
        if (cli_fd < 0) {
            if (errno == EINTR) {
                continue;
            }
            break;
        }
        struct timeval io_tv{};
        io_tv.tv_sec = 2;
        io_tv.tv_usec = 0;
        ::setsockopt(cli_fd, SOL_SOCKET, SO_RCVTIMEO, &io_tv, sizeof(io_tv));
        ::setsockopt(cli_fd, SOL_SOCKET, SO_SNDTIMEO, &io_tv, sizeof(io_tv));

        /* Wait until ingress payload arrives in sk_receive_queue (tcp_v4_rcv complete),
         * then peek at the URI via MSG_PEEK so fault injection is strictly conditional
         * on the query parameter while /compute?input=normal runs a clean Fast Path. */
        struct pollfd pfd{};
        pfd.fd = cli_fd;
        pfd.events = POLLIN;
        (void)::poll(&pfd, 1, 50);

        char peek_buf[512] = {};
        ssize_t peek_n = ::recv(cli_fd, peek_buf, sizeof(peek_buf) - 1, MSG_PEEK);
        std::string peek_uri(peek_buf, (peek_n > 0) ? static_cast<size_t>(peek_n) : 0);

        const bool is_normal_fast = (peek_uri.find("normal") != std::string::npos || fast_storage);
        const bool is_rcvbuf_stall = (peek_uri.find("rcvbuf_stall") != std::string::npos ||
                                      peek_uri.find("gc_pause") != std::string::npos);
        const bool is_page_fault = (peek_uri.find("page_fault") != std::string::npos ||
                                    peek_uri.find("fsync_disk_mm") != std::string::npos ||
                                    peek_uri.find("mm_fault") != std::string::npos);

        int queued_stall_ms = g_next_recv_stall_ms.exchange(0);
        int stall_us = is_rcvbuf_stall ? 20000
                                       : (queued_stall_ms > 0 ? queued_stall_ms * 1000
                                                              : (is_normal_fast ? 0 : 1000));
        if (stall_us > 0) {
            ::usleep(static_cast<useconds_t>(stall_us));
        }

        /* Only allocate an un-faulted demand-zero anonymous page when page_fault /
         * fsync_disk_mm is requested; normal requests use the pre-faulted stack buffer (pf:0). */
        size_t mmap_sz = 65536;
        char *mmap_buf = static_cast<char *>(MAP_FAILED);
        if (is_page_fault) {
            mmap_buf = static_cast<char *>(
                ::mmap(nullptr, mmap_sz, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0));
        }
        char fallback_buf[4096];
        char *read_target = (mmap_buf != MAP_FAILED) ? mmap_buf : fallback_buf;

        ssize_t n = ::read(cli_fd, read_target, 4095);
        if (n > 0) {
            read_target[n] = '\0';
            std::string parsed = parse_http_request(read_target, static_cast<size_t>(n));
            if (mmap_buf != MAP_FAILED) {
                ::munmap(mmap_buf, mmap_sz);
                mmap_buf = static_cast<char *>(MAP_FAILED);
            }

            if (parsed.find("gc_pause") != std::string::npos ||
                parsed.find("rcvbuf_stall") != std::string::npos) {
                g_next_recv_stall_ms.store(20);
                if (!run_once) {
                    trigger_loopback_followup(port);
                }
            }

            bool auth_ok = validate_auth_header(parsed);
            if (auth_ok) {
                const bool zero_futex = (parsed.find("normal") != std::string::npos ||
                                         parsed.find("redos") != std::string::npos ||
                                         parsed.find("pure_alu") != std::string::npos ||
                                         fast_storage);
                const bool heavy_futex = (parsed.find("futex") != std::string::npos ||
                                          parsed.find("convoy") != std::string::npos ||
                                          parsed.find("thundering_herd") != std::string::npos);
                int futex_hold_us = zero_futex ? 0 : (heavy_futex ? 8000 : 2500);

                if (futex_hold_us > 0) {
                    ::pthread_mutex_lock(&g_handoff_futex_mtx);
                }
                bool enqueued = false;
                {
                    std::lock_guard<std::mutex> lk(g_queue_mtx);
                    if (g_task_queue.size() < kMaxTaskQueueSize) {
                        g_task_queue.push(RequestTask{cli_fd, parsed, fast_storage});
                        enqueued = true;
                    }
                }
                if (enqueued) {
                    g_queue_cv.notify_one();
                } else {
                    ::close(cli_fd);
                }
                if (futex_hold_us > 0) {
                    ::usleep(static_cast<useconds_t>(futex_hold_us));
                    ::pthread_mutex_unlock(&g_handoff_futex_mtx);
                }
            } else {
                ::close(cli_fd);
            }
        } else {
            if (mmap_buf != MAP_FAILED) {
                ::munmap(mmap_buf, mmap_sz);
            }
            ::close(cli_fd);
        }

        if (run_once) {
            std::this_thread::sleep_for(std::chrono::milliseconds(80));
            break;
        }
    }

    {
        std::lock_guard<std::mutex> lk(g_queue_mtx);
        g_shutdown = true;
    }
    g_queue_cv.notify_all();
    if (worker.joinable()) {
        worker.join();
    }
    ::close(srv_fd);
    if (lib_handle) {
        ::dlclose(lib_handle);
    }
    return 0;
}
