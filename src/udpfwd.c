#define _GNU_SOURCE 1
#define UDPFWD_ONLY 1  /* Enable lightweight UDP-only proxy_conn structure */

#include "common.h"
#include "conn_pool.h"
#include "fwd_util.h"
#include "proxy_conn.h"
#include "list.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stddef.h>
#include <unistd.h>
#include <errno.h>
#include <assert.h>
#include <syslog.h>
#include <fcntl.h>
#include <signal.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <netdb.h>
#include <time.h>
#include <stdbool.h>
#include <stdint.h>
#include <limits.h>

#ifdef __linux__
#include <sys/epoll.h>
#include <sys/uio.h>
#else
#define ERESTART 700
#include "no-epoll.h"
#endif

#define KEEPALIVE_LOG_INTERVAL_SEC 60
#define DEFAULT_CONN_TIMEOUT_SEC 300
#define DEFAULT_HASH_TABLE_SIZE 128u
#define MAX_HASH_TABLE_SIZE (1u << 20)

#define FNV_PRIME_32 0x01000193
#define FNV_OFFSET_32 0x811c9dc5
#define GOLDEN_RATIO_32 0x9e3779b9

#define HIGH_WATER_MARK_PERCENT 95
#define TIME_GAP_WARNING_THRESHOLD_SEC 120
#define ERR_LOG_INTERVAL_SEC 10
#define DIAG_SILENCE_MS 10000

/* Compiler optimization hints */
#ifndef likely
#define likely(x) __builtin_expect(!!(x), 1)
#endif
#ifndef unlikely
#define unlikely(x) __builtin_expect(!!(x), 0)
#endif

#define countof(arr) (sizeof(arr) / sizeof((arr)[0]))
#define MAX_EVENTS 256
#define EPOLL_WAIT_TIMEOUT_MS 500
#define CLIENT_MAX_ITERATIONS 128
#define SERVER_MAX_ITERATIONS 128
#define MAINT_INTERVAL_SEC 2
#define MAX_EXPIRE_PER_SWEEP 64
#define MAX_SCAN_PER_SWEEP 128
#ifndef UDP_PROXY_SOCKBUF_CAP
#define UDP_PROXY_SOCKBUF_CAP (1024 * 1024)
#endif

#ifndef UDP_PROXY_DGRAM_CAP
/* Max safe UDP payload size: 1500 - 8 (UDP header) - 20 (IPv4 header) */
#define UDP_PROXY_DGRAM_CAP 1472
#endif

#if (UDP_PROXY_DGRAM_CAP <= 0) || (UDP_PROXY_DGRAM_CAP > 65507)
#error "UDP_PROXY_DGRAM_CAP must be between 1 and 65507."
#endif

#ifndef UDP_PROXY_BATCH_SZ
#define UDP_PROXY_BATCH_SZ 16
#endif

#ifndef UDP_PROXY_MAX_CONNS
#define UDP_PROXY_MAX_CONNS 64
#endif

static struct list_head *conn_tbl_hbase;
struct ip_counter {
    union sockaddr_inx addr;
    unsigned count;
    struct ip_counter *next;
};
static struct ip_counter **ip_buckets;
static unsigned g_conn_tbl_hash_size;
static unsigned conn_tbl_len;
static struct conn_pool g_conn_pool;
static int g_sockbuf_cap_runtime = UDP_PROXY_SOCKBUF_CAP;
static int g_conn_pool_capacity = UDP_PROXY_MAX_CONNS;
#ifdef __linux__
static int g_batch_sz_runtime = UDP_PROXY_BATCH_SZ;
/* The event loop is single-threaded, so both directions reuse these buffers. */
static struct {
    struct mmsghdr client_rx[UDP_PROXY_BATCH_SZ];
    struct mmsghdr server_rx[UDP_PROXY_BATCH_SZ];
    struct mmsghdr upstream_tx[UDP_PROXY_BATCH_SZ];
    struct mmsghdr downstream_tx[UDP_PROXY_BATCH_SZ];
    struct iovec rx_iov[UDP_PROXY_BATCH_SZ];
    struct iovec tx_iov[UDP_PROXY_BATCH_SZ];
    union sockaddr_inx client_addrs[UDP_PROXY_BATCH_SZ];
    char payloads[UDP_PROXY_BATCH_SZ][UDP_PROXY_DGRAM_CAP];
} g_batch;
#endif
static LIST_HEAD(g_lru_list);
static struct epoll_event *g_pending_evs;
static int g_pending_nevs;
static time_t g_now_ts;
static unsigned int (*bucket_index_fun)(const union sockaddr_inx *);
static struct {
    uint64_t packets_processed;
    uint64_t bytes_processed;
    uint64_t hash_collisions;
    uint64_t connections_created;
    uint64_t connections_evicted;
    uint64_t connections_expired;
    uint64_t packets_dropped;  /* Application discards, not network losses */
    uint64_t send_errors;      /* Additional send error tracking */
    uint64_t recv_errors;      /* Receive error tracking */
    uint64_t soft_errors;      /* ICMP-induced errors on server sockets (session kept) */
    uint64_t packets_truncated; /* Datagrams larger than UDP_PROXY_DGRAM_CAP, dropped */
    uint64_t per_ip_rejected;  /* New sessions refused by -i limit */
    time_t start_time;         /* Process start time for metrics */
    uint64_t last_stats_time;  /* Last time stats were printed */
} g_stats = {0};
static struct fwd_config g_cfg;
static bool diag_enabled;
static bool g_clear_df;
static struct {
    unsigned client_rx, server_tx, server_rx, client_tx;
    unsigned client_max, server_max, over_pmtu;
    uint64_t client_bytes, server_bytes;
    int pmtu;
    unsigned refused, msgsize, again, intr, nobufs, other;
    unsigned rejected, truncated, send_drops;
    uint64_t client_overflow, server_overflow;
} diag;
static int64_t diag_start_ms, diag_last_ms, diag_max_gap;
static uint64_t client_drops_total, server_drops_total;
static bool rxq_available;

static void proxy_conn_walk_continue(int epfd);
static bool proxy_conn_evict_one(int epfd);
static void proxy_conn_put(struct proxy_conn *conn, int epfd, const char *reason);
static inline void format_client_addr(const union sockaddr_inx *addr, char *buf, size_t bufsize);
static inline bool log_ratelimit_ok(time_t *last);

static inline ssize_t udp_send_retry(int sock, const void *buf, size_t len) {
    if (sock < 0) {
        P_LOG_WARN("udp_send_retry: invalid socket descriptor %d", sock);
        return -1;
    }
    
    if (!buf || len == 0) {
        P_LOG_WARN("udp_send_retry: invalid buffer parameters");
        return -1;
    }
    
    ssize_t wr;
    int retry_count = 0;
    const int max_retries = 3;
    
    do {
        wr = send(sock, buf, len, 0);
        if (wr < 0 && errno == EINTR) {
            retry_count++;
            if (retry_count >= max_retries) {
                P_LOG_WARN("udp_send_retry: too many interrupts (%d), giving up", max_retries);
                break;
            }
        }
    } while (wr < 0 && errno == EINTR);
    
    return wr;
}

static inline void set_socket_buffers(int sock, int bufsize) {
    if (sock < 0) {
        P_LOG_WARN("set_socket_buffers: invalid socket descriptor %d", sock);
        return;
    }
    
    if (bufsize <= 0) {
        P_LOG_WARN("set_socket_buffers: invalid buffer size %d", bufsize);
        return;
    }
    
    if (setsockopt(sock, SOL_SOCKET, SO_RCVBUF, &bufsize, sizeof(bufsize)) < 0)
        P_LOG_WARN("setsockopt(SO_RCVBUF, fd=%d, size=%d): %s", sock, bufsize, strerror(errno));
    if (setsockopt(sock, SOL_SOCKET, SO_SNDBUF, &bufsize, sizeof(bufsize)) < 0)
        P_LOG_WARN("setsockopt(SO_SNDBUF, fd=%d, size=%d): %s", sock, bufsize, strerror(errno));
}

/* -F: send IPv4 datagrams without DF. A hop with a smaller MTU then fragments them
 * instead of dropping them and depending on ICMP "fragmentation needed", which may be
 * filtered and is relearned every time the kernel's cached path MTU expires.
 * IPv6 routers never fragment, so IPv6 traffic is left unchanged. On an AF_INET6
 * dual-stack socket this applies to IPv4-mapped peers. */
static void clear_df(int sock, const char *which) {
#ifdef IP_MTU_DISCOVER
    int val = IP_PMTUDISC_DONT;
    if (setsockopt(sock, IPPROTO_IP, IP_MTU_DISCOVER, &val, sizeof(val)) < 0)
        P_LOG_WARN("setsockopt(IP_MTU_DISCOVER=DONT, %s fd=%d): %s", which, sock, strerror(errno));
#else
    (void)sock;
    (void)which;
#endif
}

static bool parse_ulong_opt(const char *optarg, const char *opt_name,
                           unsigned long *out, unsigned long min, unsigned long max,
                           unsigned long default_val) {
    if (!optarg || !opt_name || !out) {
        P_LOG_WARN("Invalid parameters passed to parse_ulong_opt");
        return false;
    }
    
    /* Check for empty string */
    if (*optarg == '\0') {
        P_LOG_WARN("Empty %s value, keeping default %lu", opt_name, default_val);
        return false;
    }
    
    char *end = NULL;
    errno = 0; /* Clear errno to detect overflow */
    unsigned long v = strtoul(optarg, &end, 10);
    
    /* Check for conversion errors */
    if (end == optarg || *end != '\0') {
        P_LOG_WARN("Invalid %s value '%s' (not a number), keeping default %lu", 
                   opt_name, optarg, default_val);
        return false;
    }
    
    /* Check for overflow/underflow */
    if (errno == ERANGE) {
        P_LOG_WARN("%s value '%s' out of range, keeping default %lu", 
                   opt_name, optarg, default_val);
        return false;
    }
    
    /* Apply bounds checking */
    if (v < min) {
        P_LOG_WARN("%s value %lu below minimum %lu, using minimum", 
                   opt_name, v, min);
        v = min;
    }
    if (v > max) {
        P_LOG_WARN("%s value %lu above maximum %lu, using maximum", 
                   opt_name, v, max);
        v = max;
    }
    
    *out = v;
    return true;
}

static bool parse_long_opt(const char *optarg, const char *opt_name,
                          long *out, long min, long max,
                          long default_val) {
    if (!optarg || !opt_name || !out) {
        P_LOG_WARN("Invalid parameters passed to parse_long_opt");
        return false;
    }
    
    /* Check for empty string */
    if (*optarg == '\0') {
        P_LOG_WARN("Empty %s value, keeping default %ld", opt_name, default_val);
        return false;
    }
    
    char *end = NULL;
    errno = 0; /* Clear errno to detect overflow */
    long v = strtol(optarg, &end, 10);
    
    /* Check for conversion errors */
    if (end == optarg || *end != '\0') {
        P_LOG_WARN("Invalid %s value '%s' (not a number), keeping default %ld", 
                   opt_name, optarg, default_val);
        return false;
    }
    
    /* Check for overflow/underflow */
    if (errno == ERANGE) {
        P_LOG_WARN("%s value '%s' out of range, keeping default %ld", 
                   opt_name, optarg, default_val);
        return false;
    }
    
    /* Additional validation for positive-only parameters */
    if (min > 0 && v <= 0) {
        P_LOG_WARN("%s value %ld must be positive, keeping default %ld", 
                   opt_name, v, default_val);
        return false;
    }
    
    /* Apply bounds checking */
    if (v < min) {
        P_LOG_WARN("%s value %ld below minimum %ld, using minimum", 
                   opt_name, v, min);
        v = min;
    }
    if (v > max) {
        P_LOG_WARN("%s value %ld above maximum %ld, using maximum", 
                   opt_name, v, max);
        v = max;
    }
    
    *out = v;
    return true;
}

static void print_keepalive_status(time_t *last_log, uint64_t *last_pkts, uint64_t *last_bytes, time_t now) {
    if (!last_log || !last_pkts || !last_bytes) {
        P_LOG_WARN("print_keepalive_status: NULL parameters");
        return;
    }
    
    if (*last_log == 0) {
        *last_log = now;
        *last_pkts = g_stats.packets_processed;
        *last_bytes = g_stats.bytes_processed;
        return;
    }

    /* Handle time going backwards */
    if (now < *last_log) {
        P_LOG_DEBUG("Time went backwards (%ld -> %ld), resetting keepalive timer", *last_log, now);
        *last_log = now;
        return;
    }

    if ((long)(now - *last_log) >= KEEPALIVE_LOG_INTERVAL_SEC) {
        uint64_t packets_delta = g_stats.packets_processed - *last_pkts;
        uint64_t bytes_delta = g_stats.bytes_processed - *last_bytes;
        time_t interval = now - *last_log;

        double pps = interval > 0 ? (double)packets_delta / interval : 0.0;
        double kbps = interval > 0 ? (double)bytes_delta / interval / 1024.0 : 0.0;
        
        /* Calculate memory usage efficiency */
        double conn_efficiency = g_conn_pool.capacity > 0 ? 
            (double)conn_tbl_len * 100.0 / g_conn_pool.capacity : 0.0;
        
        P_LOG_INFO("[Keep-Alive] Status Update:");
        P_LOG_INFO("  Runtime: %ld sec, Active sessions: %u/%u (%.1f%% used)",
                   interval, conn_tbl_len, (unsigned)g_conn_pool.capacity, conn_efficiency);
        P_LOG_INFO("  Packets: %" PRIu64 " (%.1f pps), Bytes: %" PRIu64 " (%.2f KB/s)",
                   packets_delta, pps, bytes_delta, kbps);
        
        /* Health indicators */
        if (pps > 1000) {
            P_LOG_INFO("  Status: HEALTHY (high throughput)");
        } else if (pps > 100) {
            P_LOG_INFO("  Status: NORMAL (moderate throughput)");
        } else {
            P_LOG_INFO("  Status: IDLE (low throughput)");
        }

        *last_log = now;
        *last_pkts = g_stats.packets_processed;
        *last_bytes = g_stats.bytes_processed;
    }
}

static inline time_t monotonic_seconds(void) {
#ifdef __linux__
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) == 0)
        return (time_t)ts.tv_sec;
#endif
    return time(NULL);
}

static int64_t diag_ms(clockid_t clock_id) {
    struct timespec ts;
    if (clock_gettime(clock_id, &ts) != 0)
        return (int64_t)time(NULL) * 1000;
    return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static int upstream_mtu(int fd) {
#ifdef __linux__
    int mtu;
    socklen_t len = sizeof(mtu);
    bool v6 = g_cfg.dst_addr.sa.sa_family == AF_INET6;
    if (getsockopt(fd, v6 ? IPPROTO_IPV6 : IPPROTO_IP, v6 ? IPV6_MTU : IP_MTU, &mtu, &len) == 0 &&
        mtu > 0)
        return mtu;
#else
    (void)fd;
#endif
    return -1;
}

static int udp_payload_limit(int mtu) {
    int headers = g_cfg.dst_addr.sa.sa_family == AF_INET6 ? 48 : 28;
    return mtu > headers ? mtu - headers : -1;
}

static void diag_size(bool upstream, unsigned len) {
    unsigned *max_len = upstream ? &diag.server_max : &diag.client_max;
    if (len > *max_len)
        *max_len = len;
    if (upstream)
        diag.server_bytes += len;
    else
        diag.client_bytes += len;
}

/* Aggregate counters cannot attribute a quiet upstream to one of several clients. */
static struct {
    int64_t duration, idle;
    uint64_t received, submitted;
    bool warned;
} silence;

static void diag_end_silence(const char *reason) {
    if (silence.warned)
        P_LOG_INFO("[%s] unix_ms=%" PRId64 " upstream_silence_ms=%" PRId64
                   " client_rx=%" PRIu64 " server_tx=%" PRIu64 " reason=%s",
                   reason ? "DIAG-END" : "DIAG-RECOVER", diag_ms(CLOCK_REALTIME),
                   silence.duration, silence.received, silence.submitted, reason ? reason : "upstream_rx");
    memset(&silence, 0, sizeof(silence));
}

static void diag_silence(int64_t elapsed, bool final) {
    if (conn_tbl_len != 1)
        return;
    if (diag_max_gap > 2 * EPOLL_WAIT_TIMEOUT_MS) {
        diag_end_silence("loop_stall");
        return;
    }
    if (diag.server_rx || final) {
        diag_end_silence(diag.server_rx ? NULL : "shutdown");
        return;
    }
    struct proxy_conn *conn = list_first_entry(&g_lru_list, struct proxy_conn, lru);
    if (!conn->server_packets)
        return;
    if (!diag.server_tx) {
        /* Allow an isolated empty interval when a 1 Hz sender crosses a boundary. */
        if (silence.duration) {
            silence.idle += elapsed;
            if (silence.idle >= 2000)
                diag_end_silence("no_upstream_sends");
        }
        return;
    }
    silence.duration += elapsed + silence.idle;
    silence.idle = 0;
    silence.received += diag.client_rx;
    silence.submitted += diag.server_tx;
    if (!silence.warned && silence.duration >= DIAG_SILENCE_MS) {
        P_LOG_WARN("[DIAG-WARN] unix_ms=%" PRId64 " upstream_silence_ms=%" PRId64
                   " client_rx=%" PRIu64 " server_tx=%" PRIu64 " server_rx=0",
                   diag_ms(CLOCK_REALTIME), silence.duration, silence.received, silence.submitted);
        silence.warned = true;
    }
}

/* One real interval, not synthetic zero samples after a long event-loop pause. */
static int diag_tick(bool final) {
    int64_t now = diag_ms(CLOCK_MONOTONIC);
    int64_t elapsed = now - diag_start_ms;
    int64_t gap = now - diag_last_ms;
    diag_last_ms = now;
    if (gap > diag_max_gap)
        diag_max_gap = gap;
    if (!final && elapsed < 1000) {
        int wait = (int)(1000 - elapsed);
        return wait < EPOLL_WAIT_TIMEOUT_MS ? wait : EPOLL_WAIT_TIMEOUT_MS;
    }
    diag_silence(elapsed, final);
    client_drops_total += diag.client_overflow;
    server_drops_total += diag.server_overflow;
    P_LOG_INFO("[DIAG] unix_ms=%" PRId64 " span_ms=%" PRId64 " loop_gap_ms=%" PRId64
               " sessions=%u C_RX=%u S_TX=%u S_RX=%u C_TX=%u reject=%u trunc=%u send_drop=%u"
               " C_MAX=%u S_MAX=%u C_BYTES=%" PRIu64 " S_BYTES=%" PRIu64 " PMTU=%d C_OVER_PMTU=%d"
               " C_RXQ_DROP=%" PRIu64 " S_RXQ_DROP=%" PRIu64
               " ECONNREFUSED=%u EMSGSIZE=%u EAGAIN=%u EINTR=%u ENOBUFS=%u other_err=%u%s%s",
               diag_ms(CLOCK_REALTIME), elapsed, diag_max_gap, conn_tbl_len,
               diag.client_rx, diag.server_tx, diag.server_rx, diag.client_tx,
               diag.rejected, diag.truncated, diag.send_drops,
               diag.client_max, diag.server_max, diag.client_bytes, diag.server_bytes,
               diag.pmtu > 0 ? diag.pmtu : -1, diag.pmtu > 0 ? (int)diag.over_pmtu : -1,
               diag.client_overflow, diag.server_overflow,
               diag.refused, diag.msgsize, diag.again, diag.intr, diag.nobufs, diag.other,
               diag_max_gap > 2 * EPOLL_WAIT_TIMEOUT_MS ? " LOOP_STALL" : "", final ? " final" : "");
    diag_start_ms = now;
    diag_max_gap = 0;
    memset(&diag, 0, sizeof(diag));
    return EPOLL_WAIT_TIMEOUT_MS;
}

static int diag_local_port(int fd) {
    union sockaddr_inx local;
    socklen_t len = sizeof(local);
    if (getsockname(fd, &local.sa, &len) < 0)
        return -1;
    return ntohs(*port_of_sockaddr(&local));
}

static void diag_session(struct proxy_conn *conn, const char *event) {
    if (diag.pmtu || conn_tbl_len != 1)
        diag.pmtu = -1;
    diag_end_silence("session_change");
    char addr[INET6_ADDRSTRLEN] = "?";
    format_client_addr(&conn->cli_addr, addr, sizeof(addr));
    P_LOG_INFO("[DIAG-SESSION] unix_ms=%" PRId64 " event=%s client=[%s]:%d fd=%d upstream_port=%d"
               " client_pkts=%lu server_pkts=%lu",
               diag_ms(CLOCK_REALTIME), event, addr, ntohs(*port_of_sockaddr(&conn->cli_addr)),
               conn->svr_sock, diag_local_port(conn->svr_sock), conn->client_packets, conn->server_packets);
}

/* Count every observed error, but only log the first detail per class per interval. */
static void diag_error(int fd, const char *op, int err, int attempted_len, bool upstream) {
    int saved = errno;
    int mtu = -1;
    if (upstream && err == EMSGSIZE) {
        static time_t last_mtu_warn;
        bool warn = log_ratelimit_ok(&last_mtu_warn);
        if (warn || (diag_enabled && !diag.msgsize))
            mtu = upstream_mtu(fd);
        if (warn) {
            char target[INET6_ADDRSTRLEN] = "?";
            format_client_addr(&g_cfg.dst_addr, target, sizeof(target));
            int payload = udp_payload_limit(mtu);
            P_LOG_WARN("[PMTU] target=[%s]:%d op=%s attempted_len=%d path_mtu=%d"
                       " max_udp_payload=%d receive_cap=%d (-1=unknown). Check tunnel MTU and encapsulation.",
                       target, ntohs(*port_of_sockaddr(&g_cfg.dst_addr)), op, attempted_len,
                       mtu, payload, UDP_PROXY_DGRAM_CAP);
            /* OpenVPN AEAD data packets add at most 28 bytes (opcode/peer-id, 64-bit
             * epoch packet ID, 16-byte tag) on top of the tunnel packet. */
            if (payload > 28)
                P_LOG_WARN("[PMTU] OpenVPN (AES-GCM/ChaCha20): set server tun-mtu <= %d"
                           " (pushed to clients) or client 'mssfix %d mtu' to avoid fragmentation.",
                           payload - 28, mtu);
        }
        errno = saved;
    }
    if (!diag_enabled)
        return;
    unsigned *count;
    switch (err) {
    case ECONNREFUSED: count = &diag.refused; break;
    case EMSGSIZE: count = &diag.msgsize; break;
    case EAGAIN: count = &diag.again; break;
    case EINTR: count = &diag.intr; break;
    case ENOBUFS: count = &diag.nobufs; break;
    default: count = &diag.other; break;
    }
    if (++*count != 1)
        return;
    P_LOG_INFO("[DIAG-ERROR] unix_ms=%" PRId64 " side=%s op=%s fd=%d local_port=%d"
               " errno=%d (%s) attempted_len=%d path_mtu=%d",
               diag_ms(CLOCK_REALTIME), upstream ? "server" : "client", op, fd,
               diag_local_port(fd), err, strerror(err), attempted_len, mtu);
    errno = saved;
}

static void print_statistics(time_t start_time) {
    time_t runtime = monotonic_seconds() - start_time;
    
    P_LOG_INFO("=== UDP Forwarder Performance Statistics ===");
    P_LOG_INFO("Runtime: %ld seconds", runtime);
    P_LOG_INFO("  Total packets processed: %" PRIu64, g_stats.packets_processed);
    P_LOG_INFO("  Total bytes processed: %" PRIu64 " (%.2f MB)",
               g_stats.bytes_processed, (double)g_stats.bytes_processed / (1024.0 * 1024.0));
    P_LOG_INFO("  Connections created: %" PRIu64, g_stats.connections_created);
    P_LOG_INFO("  Connections expired: %" PRIu64, g_stats.connections_expired);
    P_LOG_INFO("  Connections evicted: %" PRIu64, g_stats.connections_evicted);
    P_LOG_INFO("  Packets dropped: %" PRIu64, g_stats.packets_dropped);
    if (diag_enabled && rxq_available)
        P_LOG_INFO("  Observed kernel RX drops: client=%" PRIu64 " server=%" PRIu64,
                   client_drops_total, server_drops_total);
    else
        P_LOG_INFO("  Kernel RX drops: not collected or incomplete");
    P_LOG_INFO("  Send errors: %" PRIu64, g_stats.send_errors);
    P_LOG_INFO("  Receive errors: %" PRIu64, g_stats.recv_errors);
    P_LOG_INFO("  Soft (ICMP) errors: %" PRIu64, g_stats.soft_errors);
    P_LOG_INFO("  Truncated datagrams dropped: %" PRIu64, g_stats.packets_truncated);
    P_LOG_INFO("  Sessions refused by per-IP limit: %" PRIu64, g_stats.per_ip_rejected);
    P_LOG_INFO("  Hash collisions: %" PRIu64 " (avg probe: %.2f)", g_stats.hash_collisions,
               g_stats.packets_processed > 0 ? (double)g_stats.hash_collisions / g_stats.packets_processed : 0.0);
    P_LOG_INFO("  Active connections: %u/%u", conn_tbl_len, (unsigned)g_conn_pool.capacity);
    P_LOG_INFO("  Hash table size: %u buckets", g_conn_tbl_hash_size);

    /* Performance warnings and recommendations */
    if (g_stats.packets_processed > 0) {
        double collision_rate = (double)g_stats.hash_collisions * 100.0 / g_stats.packets_processed;
        if (collision_rate > 50.0) {
            P_LOG_WARN("High hash collision rate detected (%.1f%%). Consider increasing hash table size (-H).",
                       collision_rate);
        }
        
        double drop_rate = (double)g_stats.packets_dropped * 100.0 / g_stats.packets_processed;
        if (drop_rate > 1.0) {
            P_LOG_WARN("High packet drop rate detected (%.1f%%). Network may be congested or buffers insufficient.",
                       drop_rate);
        }
        
        double error_rate = (double)(g_stats.send_errors + g_stats.recv_errors) * 100.0 / g_stats.packets_processed;
        if (error_rate > 0.1) {
            P_LOG_WARN("High error rate detected (%.1f%%). Check system resources and network stability.",
                       error_rate);
        }
    }
    
    if (g_stats.packets_dropped > 0) {
        P_LOG_WARN("Packets dropped (%" PRIu64 "). Check session limits, datagram sizes and send errors.",
                   g_stats.packets_dropped);
    }
    
    if (g_stats.send_errors > 0 || g_stats.recv_errors > 0) {
        P_LOG_WARN("Network errors detected - Send: %" PRIu64 ", Receive: %" PRIu64 ". Consider network diagnostics.",
                   g_stats.send_errors, g_stats.recv_errors);
    }

    /* Throughput calculations */
    if (g_stats.packets_processed > 0 && runtime > 0) {
        double pps = (double)g_stats.packets_processed / runtime;
        double kbps = (double)g_stats.bytes_processed / runtime / 1024.0;
        
        P_LOG_INFO("  Average throughput: %.0f packets/sec, %.2f KB/sec", pps, kbps);
    }
    if (g_stats.packets_processed > 0) {
        uint64_t submitted = g_stats.packets_processed - g_stats.packets_dropped;
        P_LOG_INFO("  Local submission rate: %.2f%% (%" PRIu64 "/%" PRIu64 ")",
                   (double)submitted * 100.0 / g_stats.packets_processed, submitted, g_stats.packets_processed);
    }
    P_LOG_INFO("  End-to-end delivery: unknown (UDP)");
    
    P_LOG_INFO("=== End Statistics ===");
}

static inline time_t cached_now_seconds(void) {
    if (g_now_ts == 0)
        g_now_ts = monotonic_seconds();
    return g_now_ts;
}

static int safe_close(int fd) {
    if (fd < 0) {
        P_LOG_DEBUG("safe_close: invalid file descriptor %d", fd);
        return 0;
    }
    
    int retry_count = 0;
    const int max_retries = 3;
    
    while (close(fd) != 0) {
        if (errno != EINTR) {
            P_LOG_WARN("safe_close(fd=%d): %s", fd, strerror(errno));
            return -1;
        }
        
        retry_count++;
        if (retry_count >= max_retries) {
            P_LOG_WARN("safe_close: too many interrupts (%d) for fd=%d, giving up", max_retries, fd);
            return -1;
        }
    }
    
    return 0;
}

static inline bool is_wouldblock(int e) {
    return likely(e == EAGAIN) || e == EWOULDBLOCK;
}

static inline bool is_temporary_errno(int e) {
    return likely(e == EINTR) || is_wouldblock(e);
}

/* Errors reported on a connected UDP socket that come from ICMP feedback or
 * transient local conditions. The socket stays usable, so the session is kept. */
static inline bool is_soft_udp_errno(int e) {
    switch (e) {
    case ECONNREFUSED:
    case EHOSTUNREACH:
    case ENETUNREACH:
    case EHOSTDOWN:
    case ENETDOWN:
    case EPERM:
    case EACCES:
    case EMSGSIZE:
    case ENOBUFS:
    case ENOMEM:
        return true;
    default:
        return false;
    }
}

static inline bool log_ratelimit_ok(time_t *last) {
    time_t now = cached_now_seconds();
    if (*last != 0 && now >= *last && now - *last < ERR_LOG_INTERVAL_SEC)
        return false;
    *last = now;
    return true;
}

static void warn_conn_error(struct proxy_conn *conn, const char *what, int err) {
    char s_addr[INET6_ADDRSTRLEN];
    if (!log_ratelimit_ok(&conn->last_addr_warn))
        return;
    format_client_addr(&conn->cli_addr, s_addr, sizeof(s_addr));
    P_LOG_WARN("%s for %s:%d: %s (session kept, further errors suppressed for %ds)", what,
               s_addr, ntohs(*port_of_sockaddr(&conn->cli_addr)), strerror(err),
               ERR_LOG_INTERVAL_SEC);
}

static void note_truncated(const char *from, const union sockaddr_inx *addr) {
    static time_t last_warn;
    char s_addr[INET6_ADDRSTRLEN] = "?";
    g_stats.packets_truncated++;
    if (diag_enabled)
        diag.truncated++;
    g_stats.packets_dropped++;
    if (!log_ratelimit_ok(&last_warn))
        return;
    if (addr && (addr->sa.sa_family == AF_INET || addr->sa.sa_family == AF_INET6))
        format_client_addr(addr, s_addr, sizeof(s_addr));
    P_LOG_WARN("Dropped datagram from %s (%s) larger than %d bytes (total dropped: %" PRIu64
               "). Lower the tunnel MTU or rebuild with a larger -DUDP_PROXY_DGRAM_CAP.",
               from, s_addr, UDP_PROXY_DGRAM_CAP, g_stats.packets_truncated);
}

static void note_send_failure(struct proxy_conn *conn, const char *what, int err) {
    if (diag_enabled)
        diag.send_drops++;
    g_stats.packets_dropped++;
    if (is_wouldblock(err) || err == EINTR)
        return;
    g_stats.send_errors++;
    warn_conn_error(conn, what, err);
}

/* A pending ICMP error (port unreachable, frag needed, ...) on the connected upstream
 * socket is returned and cleared by the next send(), and that datagram is not sent.
 * It belongs to an earlier packet, so retry this one once instead of dropping it. */
static ssize_t send_upstream(struct proxy_conn *conn, const void *buf, size_t len) {
    ssize_t wr = udp_send_retry(conn->svr_sock, buf, len);
    if (wr < 0 && is_soft_udp_errno(errno)) {
        int err = errno;
        diag_error(conn->svr_sock, "send", err, (int)len, true);
        g_stats.soft_errors++;
        warn_conn_error(conn, "send(server)", err);
        wr = udp_send_retry(conn->svr_sock, buf, len);
    }
    return wr;
}

/* Returns false if the server socket is unusable and the session must be closed. */
static bool consume_server_sock_error(struct proxy_conn *conn) {
    int err = 0;
    socklen_t len = sizeof(err);
    if (getsockopt(conn->svr_sock, SOL_SOCKET, SO_ERROR, &err, &len) < 0) {
        diag_error(conn->svr_sock, "getsockopt", errno, -1, true);
        return false;
    }
    if (err == 0)
        return true;
    diag_error(conn->svr_sock, "SO_ERROR", err, -1, true);
    if (!is_soft_udp_errno(err))
        return false;
    g_stats.soft_errors++;
    warn_conn_error(conn, "server socket error", err);
    return true;
}

static inline void log_if_unexpected_errno(const char *what) {
    int e = errno;
    if (!is_temporary_errno(e)) {
        P_LOG_WARN("%s: %s", what, strerror(e));
        
        /* Track error statistics */
        if (strstr(what, "send") || strstr(what, "sendmmsg")) {
            g_stats.send_errors++;
        } else if (strstr(what, "recv") || strstr(what, "recvmmsg")) {
            g_stats.recv_errors++;
        }
    }
}

static inline bool validate_packet(const char *data, size_t len, const union sockaddr_inx *src) {
    /* Validate input parameters */
    if (!data || !src) {
        P_LOG_WARN("validate_packet: NULL data or src pointer");
        return false;
    }
    
    /* Basic sanity check: packet must be non-empty and within MTU limits */
    if (len == 0) {
        P_LOG_DEBUG("validate_packet: empty packet discarded");
        return false;
    }
    
    if (len > UDP_PROXY_DGRAM_CAP) {
        P_LOG_WARN("validate_packet: oversized packet (%zu bytes) discarded", len);
        return false;
    }
    
    /* Validate address family */
    if (src->sa.sa_family != AF_INET && src->sa.sa_family != AF_INET6) {
        P_LOG_WARN("validate_packet: unsupported address family %d", src->sa.sa_family);
        return false;
    }
    
    return true;
}

static inline bool is_power_of_two(unsigned v) {
    return v && ((v & (v - 1)) == 0);
}

#ifndef __linux__
static inline void proxy_conn_hold(struct proxy_conn *conn) {
    if (!conn) {
        P_LOG_WARN("proxy_conn_hold: NULL connection pointer");
        return;
    }
    if (conn->ref_count == UINT_MAX) {
        P_LOG_WARN("proxy_conn_hold: reference count overflow detected");
        return;
    }
    conn->ref_count++;
}
#endif

static struct proxy_conn *init_proxy_conn(struct proxy_conn *conn) {
    if (!conn) {
        P_LOG_WARN("init_proxy_conn: NULL connection pointer");
        return NULL;
    }

    memset(conn, 0, sizeof(*conn));
    conn->ref_count = 1;
    conn->svr_sock = -1;
    return conn;
}

static inline uint32_t hash_addr(const union sockaddr_inx *sa) {
    uint32_t hash = 0;

    if (sa->sa.sa_family != AF_INET && sa->sa.sa_family != AF_INET6) {
        P_LOG_WARN("Unsupported address family: %d", sa->sa.sa_family);
        return 0;
    }

    if (sa->sa.sa_family == AF_INET) {
        /* Use FNV-1a hash for better distribution */
        const uint32_t FNV_PRIME = FNV_PRIME_32;
        const uint32_t FNV_OFFSET = FNV_OFFSET_32;

        hash = FNV_OFFSET;
        const uint8_t *bytes = (const uint8_t *)&sa->sin.sin_addr.s_addr;
        for (int i = 0; i < 4; i++) {
            hash ^= bytes[i];
            hash *= FNV_PRIME;
        }

        /* Mix in port for better distribution */
        uint16_t port = sa->sin.sin_port;
        hash ^= port;
        hash *= FNV_PRIME;
    } else if (sa->sa.sa_family == AF_INET6) {
        /* For IPv6, use a more sophisticated hash */
        const uint32_t *words = (const uint32_t *)&sa->sin6.sin6_addr;
        hash = words[0] ^ words[1] ^ words[2] ^ words[3];

        /* Mix in port */
        hash ^= sa->sin6.sin6_port;
        hash = hash * GOLDEN_RATIO_32; /* Golden ratio hash */
    }

    return hash;
}

static inline unsigned int proxy_conn_hash_bitwise(const union sockaddr_inx *sa) {
    uint32_t h = hash_addr(sa);
    return h & (g_conn_tbl_hash_size - 1);
}

static inline unsigned int proxy_conn_hash_mod(const union sockaddr_inx *sa) {
    uint32_t h = hash_addr(sa);
    return h % g_conn_tbl_hash_size;
}

static inline void format_client_addr(const union sockaddr_inx *addr, char *buf, size_t bufsize) {
    if (!addr || !buf || bufsize == 0)
        return;
    inet_ntop(addr->sa.sa_family, addr_of_sockaddr(addr), buf, bufsize);
}

static inline void touch_proxy_conn(struct proxy_conn *conn) {
    if (g_cfg.proxy_conn_timeo == 0)
        return;

    time_t now = cached_now_seconds();
    time_t old_active = conn->last_active;

    /* Handle time going backwards (system clock adjustment) */
    if (now < old_active) {
        conn->last_active = now;
        return;
    }

    conn->last_active = now;

    if (old_active != now && (now - old_active) > TIME_GAP_WARNING_THRESHOLD_SEC) {
        char s_addr[INET6_ADDRSTRLEN];
        format_client_addr(&conn->cli_addr, s_addr, sizeof(s_addr));
        P_LOG_WARN("Large time gap for %s:%d: gap=%ld sec. System may have been suspended.",
                   s_addr, ntohs(*port_of_sockaddr(&conn->cli_addr)),
                   (long)(now - old_active));
    }
}

/* Refresh both the idle timestamp and the LRU position. The expiry sweep stops at
 * the first non-expired LRU entry, so LRU order must follow last_active in both
 * directions; otherwise a server-active session at the head hides expired ones. */
static inline void proxy_conn_mark_active(struct proxy_conn *conn) {
    touch_proxy_conn(conn);
    if (g_lru_list.prev != &conn->lru)
        list_move_tail(&conn->lru, &g_lru_list);
}

static inline bool is_same_ip(const union sockaddr_inx *a, const union sockaddr_inx *b) {
    if (a->sa.sa_family != b->sa.sa_family)
        return false;
    if (a->sa.sa_family == AF_INET)
        return a->sin.sin_addr.s_addr == b->sin.sin_addr.s_addr;
    return memcmp(&a->sin6.sin6_addr, &b->sin6.sin6_addr, sizeof(struct in6_addr)) == 0;
}

/* Match is_same_ip: ignore the source port and IPv6 scope ID. */
static struct ip_counter **ip_counter_slot(const union sockaddr_inx *addr) {
    const uint8_t *bytes = addr_of_sockaddr(addr);
    size_t len = addr->sa.sa_family == AF_INET ? sizeof(struct in_addr) : sizeof(struct in6_addr);
    uint32_t hash = FNV_OFFSET_32;
    for (size_t i = 0; i < len; i++)
        hash = (hash ^ bytes[i]) * FNV_PRIME_32;

    struct ip_counter **slot = &ip_buckets[hash % g_conn_tbl_hash_size];
    while (*slot && !is_same_ip(addr, &(*slot)->addr))
        slot = &(*slot)->next;
    return slot;
}

static void release_ip_slot(const union sockaddr_inx *addr) {
    struct ip_counter **slot = ip_counter_slot(addr);
    struct ip_counter *entry = *slot;
    assert(entry && entry->count > 0);
    if (--entry->count == 0) {
        *slot = entry->next;
        free(entry);
    }
}

#ifdef __linux__
static void diag_enable_rxq(int fd) {
    int on = 1;
    if (setsockopt(fd, SOL_SOCKET, SO_RXQ_OVFL, &on, sizeof(on)) < 0) {
        rxq_available = false;
        P_LOG_WARN("[DIAG] SO_RXQ_OVFL unavailable fd=%d: %s", fd, strerror(errno));
    }
}

/* The kernel returns a cumulative 32-bit counter on subsequent received packets. */
static uint32_t listener_drops;
static union {
    size_t align;
    unsigned char control[CMSG_SPACE(sizeof(uint32_t))];
} diag_control[UDP_PROXY_BATCH_SZ];

static void diag_prepare_rx(struct msghdr *msg, int i) {
    msg->msg_control = diag_control[i].control;
    msg->msg_controllen = sizeof(diag_control[i].control);
}

static void diag_rx(struct mmsghdr *msgs, int n, struct proxy_conn *conn) {
    uint32_t *last = conn ? &conn->rxq_drops : &listener_drops;
    uint64_t *drops = conn ? &diag.server_overflow : &diag.client_overflow;
    if (conn)
        diag.server_rx += n;
    else
        diag.client_rx += n;
    for (int i = 0; i < n; i++) {
        struct msghdr *msg = &msgs[i].msg_hdr;
        if (!(msg->msg_flags & MSG_TRUNC))
            diag_size(conn != NULL, msgs[i].msg_len);
        for (struct cmsghdr *c = CMSG_FIRSTHDR(msg); c; c = CMSG_NXTHDR(msg, c)) {
            if (c->cmsg_level == SOL_SOCKET && c->cmsg_type == SO_RXQ_OVFL &&
                c->cmsg_len >= CMSG_LEN(sizeof(uint32_t))) {
                uint32_t current;
                memcpy(&current, CMSG_DATA(c), sizeof(current));
                *drops += (uint32_t)(current - *last);
                *last = current;
            }
        }
    }
}
#endif

static struct proxy_conn *proxy_conn_get_or_create(const union sockaddr_inx *cli_addr, int epfd) {
    if (!cli_addr) {
        P_LOG_WARN("proxy_conn_get_or_create: NULL client address");
        return NULL;
    }
    
    if (epfd < 0) {
        P_LOG_WARN("proxy_conn_get_or_create: invalid epoll fd %d", epfd);
        return NULL;
    }
    
    struct list_head *chain = &conn_tbl_hbase[bucket_index_fun(cli_addr)];
    struct proxy_conn *conn = NULL;
    int svr_sock = -1;
    struct epoll_event ev;
    char s_addr[INET6_ADDRSTRLEN] = "";

    /* Track hash collisions for performance monitoring */
    int chain_len = 0;
    list_for_each_entry(conn, chain, list) {
        chain_len++;
        if (is_sockaddr_inx_equal(cli_addr, &conn->cli_addr)) {
            if (chain_len > 1)
                g_stats.hash_collisions += (chain_len - 1);
            proxy_conn_mark_active(conn);
            return conn;
        }
    }
    /* list_for_each_entry leaves conn pointing at the chain head's container */
    conn = NULL;

    /* Track collisions for new connection insertion */
    if (chain_len > 0)
        g_stats.hash_collisions += chain_len;

    static time_t last_create_warn;

    if (ip_buckets) {
        struct ip_counter **slot = ip_counter_slot(cli_addr);
        if (*slot && (*slot)->count >= (unsigned)g_cfg.max_per_ip_connections) {
            g_stats.per_ip_rejected++;
            if (log_ratelimit_ok(&last_create_warn)) {
                format_client_addr(cli_addr, s_addr, sizeof(s_addr));
                P_LOG_WARN("Per-IP session limit (%d) reached for %s, dropping new session from port %d",
                           g_cfg.max_per_ip_connections, s_addr, ntohs(*port_of_sockaddr(cli_addr)));
            }
            return NULL;
        }
        if (!*slot) {
            *slot = calloc(1, sizeof(**slot));
            if (!*slot) {
                if (log_ratelimit_ok(&last_create_warn))
                    P_LOG_ERR("Failed to allocate per-IP session counter");
                return NULL;
            }
            (*slot)->addr = *cli_addr;
        }
        /* Reserve before eviction, which may remove the last session for this IP. */
        (*slot)->count++;
    }

    /* The event loop owns the table; one successful eviction frees one slot. */
    if (conn_tbl_len >= (unsigned)g_conn_pool.capacity && !proxy_conn_evict_one(epfd)) {
        static time_t last_full_warn;
        if (log_ratelimit_ok(&last_full_warn)) {
            format_client_addr(cli_addr, s_addr, sizeof(s_addr));
            P_LOG_WARN("Conn table full with no evictable session, dropping %s:%d",
                       s_addr, ntohs(*port_of_sockaddr(cli_addr)));
        }
        goto err_unlock;
    }

    /* Create server socket with proper error handling */
    svr_sock = socket(g_cfg.dst_addr.sa.sa_family, SOCK_DGRAM, 0);
    if (svr_sock < 0) {
        if (log_ratelimit_ok(&last_create_warn))
            P_LOG_ERR("socket(svr_sock): %s", strerror(errno));
        goto err_unlock;
    }

    /* Always set socket buffer sizes for connection socket (same as listen socket) */
    set_socket_buffers(svr_sock, g_sockbuf_cap_runtime);
    if (g_clear_df && g_cfg.dst_addr.sa.sa_family == AF_INET)
        clear_df(svr_sock, "upstream");
#ifdef __linux__
    if (diag_enabled)
        diag_enable_rxq(svr_sock);
#endif

    if (connect(svr_sock, (struct sockaddr *)&g_cfg.dst_addr, sizeof_sockaddr(&g_cfg.dst_addr)) != 0) {
        diag_error(svr_sock, "connect", errno, -1, true);
        if (log_ratelimit_ok(&last_create_warn))
            P_LOG_WARN("Connection failed: %s", strerror(errno));
        goto err_unlock;
    }
    set_nonblock(svr_sock);

    /* Initialize connection structure */
    conn = init_proxy_conn(conn_pool_alloc(&g_conn_pool));
    if (!conn) {
        P_LOG_ERR("conn_pool_alloc: failed");
        goto err_unlock;
    }
    
    conn->svr_sock = svr_sock;
    conn->cli_addr = *cli_addr;
    conn->last_active = cached_now_seconds();
    
    /* Initialize LRU list head - required for list_empty() checks */
    INIT_LIST_HEAD(&conn->lru);

    /* Add to epoll */
    ev.data.ptr = conn;
    ev.events = EPOLLIN | EPOLLERR | EPOLLHUP;
    if (epoll_ctl(epfd, EPOLL_CTL_ADD, conn->svr_sock, &ev) < 0) {
        P_LOG_ERR("epoll_ctl(ADD, svr_sock): %s", strerror(errno));
        goto err_unlock;
    }

    /* Add to hash table and LRU */
    list_add_tail(&conn->list, chain);
    list_add_tail(&conn->lru, &g_lru_list);
    conn_tbl_len++;

    static bool warned_high_water = false;
    if (!warned_high_water && g_conn_pool.capacity > 0 &&
        conn_tbl_len >= (unsigned)((g_conn_pool.capacity * HIGH_WATER_MARK_PERCENT) / 100)) {
        P_LOG_WARN("UDP conn table high-water: %u/%u (~%d%%). Consider raising -C or reducing -t.",
                   conn_tbl_len, (unsigned)g_conn_pool.capacity,
                   (int)((conn_tbl_len * 100) / (unsigned)g_conn_pool.capacity));
        warned_high_water = true;
    }

    format_client_addr(cli_addr, s_addr, sizeof(s_addr));
    P_LOG_INFO("New UDP session [%s]:%d, total %u", s_addr,
               ntohs(*port_of_sockaddr(cli_addr)), conn_tbl_len);

    g_stats.connections_created++;
    if (diag_enabled)
        diag_session(conn, "CREATE");
    /* ref_count is already 1 from init_proxy_conn */
    return conn;

err_unlock:
    if (ip_buckets)
        release_ip_slot(cli_addr);
    if (conn) {
        conn_pool_release(&g_conn_pool, conn);
        conn = NULL;
    }
    if (svr_sock >= 0)
        safe_close(svr_sock);
    return NULL;
}

static void release_proxy_conn(struct proxy_conn *conn, int epfd) {
    if (!conn)
        return;

    /* The pool reuses freed slots immediately (LIFO), so any not-yet-dispatched
     * event in the current epoll batch that points here must be invalidated. */
    for (int k = 0; k < g_pending_nevs; k++) {
        if (g_pending_evs[k].data.ptr == conn)
            g_pending_evs[k].data.ptr = NULL;
    }

    list_del(&conn->list);
    conn_tbl_len--;
    if (ip_buckets)
        release_ip_slot(&conn->cli_addr);

    if (!list_empty(&conn->lru))
        list_del(&conn->lru);

    if (conn->svr_sock >= 0) {
        if (epoll_ctl(epfd, EPOLL_CTL_DEL, conn->svr_sock, NULL) < 0 &&
            errno != EBADF && errno != ENOENT)
            P_LOG_WARN("epoll_ctl(DEL, svr_sock=%d): %s", conn->svr_sock, strerror(errno));
        safe_close(conn->svr_sock);
        conn->svr_sock = -1;
    }

    conn_pool_release(&g_conn_pool, conn);
}

static void proxy_conn_put(struct proxy_conn *conn, int epfd, const char *reason) {
    if (!conn) {
        P_LOG_WARN("proxy_conn_put: NULL connection pointer");
        return;
    }
    
    if (conn->ref_count == 0) {
        P_LOG_WARN("proxy_conn_put: reference count already zero");
        return;
    }
    
    if (--conn->ref_count == 0) {
        if (diag_enabled)
            diag_session(conn, reason);
        release_proxy_conn(conn, epfd);
    }
}

static void proxy_conn_walk_continue(int epfd) {
    if (list_empty(&g_lru_list))
        return;

    time_t now = cached_now_seconds();
    LIST_HEAD(reap_list);
    struct proxy_conn *conn, *tmp;
    size_t reaped = 0, scanned = 0;
    list_for_each_entry_safe(conn, tmp, &g_lru_list, lru) {
        if (g_shutdown_requested)
            return;

        if (++scanned >= MAX_SCAN_PER_SWEEP)
            break;

        /* Handle time going backwards - reset last_active to current time */
        if (now < conn->last_active) {
            conn->last_active = now;
            continue;
        }

        unsigned long diff = (unsigned long)(now - conn->last_active);

        if (g_cfg.proxy_conn_timeo != 0 && diff > g_cfg.proxy_conn_timeo) {
            if (unlikely(conn->ref_count != 1))
                continue;
            list_move_tail(&conn->lru, &reap_list);
            if (++reaped >= MAX_EXPIRE_PER_SWEEP)
                break;
        } else {
            break;
        }
    }

    list_for_each_entry_safe(conn, tmp, &reap_list, lru) {
        char s_addr[INET6_ADDRSTRLEN];
        const char *conn_type = "";

        if (conn->client_packets == 0 && conn->server_packets > 0)
            conn_type = " [SERVER-ONLY]";
        else if (conn->client_packets > 0 && conn->server_packets == 0)
            conn_type = " [CLIENT-ONLY]";
        else if (conn->client_packets > 0 && conn->server_packets > 0)
            conn_type = " [BIDIRECTIONAL]";

        format_client_addr(&conn->cli_addr, s_addr, sizeof(s_addr));
        P_LOG_INFO("Recycling %s:%d%s - last_active=%ld, now=%ld, idle=%ld sec, timeout=%u sec, "
                   "client_pkts=%lu, server_pkts=%lu. Client must send new data to re-establish.",
                   s_addr, ntohs(*port_of_sockaddr(&conn->cli_addr)), conn_type,
                   conn->last_active, now, (long)(now - conn->last_active), g_cfg.proxy_conn_timeo,
                   conn->client_packets, conn->server_packets);
        g_stats.connections_expired++;
        proxy_conn_put(conn, epfd, "IDLE_TIMEOUT");
    }
}

static bool proxy_conn_evict_one(int epfd) {
    static time_t last_evict_warn;
    struct proxy_conn *conn;
    list_for_each_entry(conn, &g_lru_list, lru) {
        /* Only drop the table's reference when it is the last one. */
        if (conn->ref_count != 1)
            continue;

        bool log_eviction = log_ratelimit_ok(&last_evict_warn);
        char s_addr[INET6_ADDRSTRLEN];
        unsigned port = 0;
        if (log_eviction) {
            format_client_addr(&conn->cli_addr, s_addr, sizeof(s_addr));
            port = ntohs(*port_of_sockaddr(&conn->cli_addr));
        }
        proxy_conn_put(conn, epfd, "LRU_EVICT");
        g_stats.connections_evicted++;
        if (log_eviction)
            P_LOG_WARN("Evicted LRU %s:%u [%u] (further evictions suppressed for %ds)",
                       s_addr, port, conn_tbl_len, ERR_LOG_INTERVAL_SEC);
        return true;
    }
    return false;
}

#ifdef __linux__
static void send_to_server(struct proxy_conn *conn, int first, int count) {
    int next = 0;
    conn->client_packets += count;
    if (diag_enabled) {
        /* Sample only the current window's first upstream send, never a stale route. */
        if (!diag.pmtu)
            diag.pmtu = conn_tbl_len == 1 ? upstream_mtu(conn->svr_sock) : -1;
        int limit = udp_payload_limit(diag.pmtu);
        if (limit > 0) {
            for (int i = first; i < first + count; i++)
                if (g_batch.client_rx[i].msg_len > (unsigned)limit)
                    diag.over_pmtu++;
        }
    }

    if (count > 1) {
        for (int i = 0; i < count; i++) {
            g_batch.tx_iov[i].iov_base = g_batch.payloads[first + i];
            g_batch.tx_iov[i].iov_len = g_batch.client_rx[first + i].msg_len;
        }

        int sent;
        for (int retries = 0;; retries++) {
            sent = sendmmsg(conn->svr_sock, g_batch.upstream_tx, count, 0);
            if (sent < 0)
                diag_error(conn->svr_sock, "sendmmsg", errno, g_batch.tx_iov[0].iov_len, true);
            if (sent >= 0 || errno != EINTR || retries == 2)
                break;
        }
        /* A soft error was consumed by this call; the fallback below resends the run. */
        if (sent < 0 && is_soft_udp_errno(errno)) {
            g_stats.soft_errors++;
            warn_conn_error(conn, "sendmmsg(server)", errno);
        }
        if (sent > 0) {
            if (diag_enabled)
                diag.server_tx += sent;
            for (; next < sent; next++)
                g_stats.bytes_processed += g_batch.upstream_tx[next].msg_len;
        }
    }

    /* Try the unsent packets individually so an error cannot drop the whole run. */
    for (; next < count; next++) {
        int i = first + next;
        ssize_t wr = send_upstream(conn, g_batch.payloads[i], g_batch.client_rx[i].msg_len);
        if (wr < 0) {
            diag_error(conn->svr_sock, "send", errno, g_batch.client_rx[i].msg_len, true);
            note_send_failure(conn, "send(server)", errno);
        } else {
            if (diag_enabled)
                diag.server_tx++;
            g_stats.bytes_processed += (size_t)wr;
        }
    }
}

static void handle_client_data(int lsn_sock, int epfd) {
    struct mmsghdr *msgs = g_batch.client_rx;
    const int ncap = g_batch_sz_runtime;

    for (int iterations = 0; iterations < CLIENT_MAX_ITERATIONS; iterations++) {
        for (int i = 0; i < ncap; i++) {
            msgs[i].msg_hdr.msg_namelen = sizeof(g_batch.client_addrs[i]);
            g_batch.rx_iov[i].iov_len = UDP_PROXY_DGRAM_CAP;
            if (diag_enabled)
                diag_prepare_rx(&msgs[i].msg_hdr, i);
        }

        int n = recvmmsg(lsn_sock, msgs, ncap, 0, NULL);
        if (n <= 0) {
            if (n < 0 && !is_wouldblock(errno))
                diag_error(lsn_sock, "recvmmsg", errno, -1, false);
            if (n < 0)
                log_if_unexpected_errno("recvmmsg()");
            break;
        }

        if (diag_enabled)
            diag_rx(msgs, n, NULL);
        g_now_ts = monotonic_seconds();
        for (int i = 0; i < n;) {
            int first = i++;
            union sockaddr_inx *addr = &g_batch.client_addrs[first];

            if (unlikely(msgs[first].msg_hdr.msg_flags & MSG_TRUNC)) {
                note_truncated("client", addr);
                continue;
            }
            if (unlikely(!validate_packet(g_batch.payloads[first], msgs[first].msg_len, addr))) {
                g_stats.packets_dropped++;
                if (diag_enabled)
                    diag.rejected++;
                continue;
            }

            struct proxy_conn *conn = proxy_conn_get_or_create(addr, epfd);
            if (!conn) {
                if (diag_enabled)
                    diag.rejected++;
                g_stats.packets_dropped++;
                continue;
            }

            /* Finish this run before looking up another client, which may evict it. */
            while (i < n && !(msgs[i].msg_hdr.msg_flags & MSG_TRUNC) && msgs[i].msg_len > 0 &&
                   is_sockaddr_inx_equal(addr, &g_batch.client_addrs[i])) {
                i++;
            }
            send_to_server(conn, first, i - first);
        }

        g_stats.packets_processed += n;
        if (n < ncap)
            break;
    }
}
#else
static void handle_client_data(int lsn_sock, int epfd) {
    char buffer[UDP_PROXY_DGRAM_CAP];
    union sockaddr_inx cli_addr;
    socklen_t cli_alen = sizeof(cli_addr);

    int r = recvfrom(lsn_sock, buffer, sizeof(buffer), 0, (struct sockaddr *)&cli_addr, &cli_alen);
    if (r < 0) {
        if (!is_wouldblock(errno))
            diag_error(lsn_sock, "recvfrom", errno, -1, false);
        if (errno)
            log_if_unexpected_errno("recvfrom()");
        return;
    }

    g_now_ts = monotonic_seconds();

    g_stats.packets_processed++;
    if (diag_enabled) {
        diag.client_rx++;
        diag_size(false, (unsigned)r);
    }
    if (!validate_packet(buffer, (size_t)r, &cli_addr)) {
        g_stats.packets_dropped++;
        if (diag_enabled)
            diag.rejected++;
        return;
    }

    struct proxy_conn *conn = proxy_conn_get_or_create(&cli_addr, epfd);
    if (!conn) {
        if (diag_enabled)
            diag.rejected++;
        g_stats.packets_dropped++;
        return;
    }

    proxy_conn_hold(conn);  /* Hold reference for this operation */
    conn->client_packets++;

    /* Direct send, no backlog buffering */
    ssize_t wr = send_upstream(conn, buffer, r);
    if (wr < 0) {
        diag_error(conn->svr_sock, "send", errno, r, true);
        note_send_failure(conn, "send(server)", errno);
    } else {
        if (diag_enabled)
            diag.server_tx++;
        g_stats.bytes_processed += (size_t)wr;
    }
    proxy_conn_put(conn, epfd, "RELEASE");
}
#endif

static void handle_server_data(struct proxy_conn *conn, int lsn_sock, int epfd) {
#ifdef __linux__
    struct mmsghdr *msgs = g_batch.server_rx;
    char s_addr[INET6_ADDRSTRLEN];
    const int max_iterations = SERVER_MAX_ITERATIONS;
    const int ncap = g_batch_sz_runtime;

    for (int iterations = 0; iterations < max_iterations; iterations++) {
        for (int i = 0; i < ncap; i++) {
            g_batch.rx_iov[i].iov_len = UDP_PROXY_DGRAM_CAP;
            msgs[i].msg_hdr.msg_iov = &g_batch.rx_iov[i];
            msgs[i].msg_hdr.msg_iovlen = 1;
            msgs[i].msg_hdr.msg_name = NULL;
            msgs[i].msg_hdr.msg_namelen = 0;
            if (diag_enabled)
                diag_prepare_rx(&msgs[i].msg_hdr, i);
        }

        int n = recvmmsg(conn->svr_sock, msgs, ncap, 0, NULL);
        if (n <= 0) {
            if (n < 0) {
                int e = errno;
                if (!is_wouldblock(e))
                    diag_error(conn->svr_sock, "recvmmsg", e, -1, true);
                if (is_temporary_errno(e))
                    break; /* drained */
                if (is_soft_udp_errno(e)) {
                    /* pending ICMP error was consumed; socket is still usable */
                    g_stats.soft_errors++;
                    warn_conn_error(conn, "recvmmsg(server)", e);
                    continue;
                }
                log_if_unexpected_errno("recvmmsg(server)");
                /* fatal error on server socket: close session */
                proxy_conn_put(conn, epfd, "RECV_FATAL");
            }
            return;
        }

        g_now_ts = monotonic_seconds();
        if (diag_enabled)
            diag_rx(msgs, n, conn);
        conn->server_packets += n;
        proxy_conn_mark_active(conn);

        int m = 0;
        for (int i = 0; i < n; i++) {
            if (unlikely(msgs[i].msg_hdr.msg_flags & MSG_TRUNC)) {
                note_truncated("server", &conn->cli_addr);
                continue;
            }
            struct mmsghdr *out = &g_batch.downstream_tx[m];
            g_batch.tx_iov[m].iov_base = g_batch.payloads[i];
            g_batch.tx_iov[m].iov_len = msgs[i].msg_len;
            out->msg_hdr.msg_name = &conn->cli_addr;
            out->msg_hdr.msg_namelen = (socklen_t)sizeof_sockaddr(&conn->cli_addr);
            out->msg_len = 0;
            out->msg_hdr.msg_iov = &g_batch.tx_iov[m];
            out->msg_hdr.msg_iovlen = 1;
            m++;
        }
        g_stats.packets_processed += n;

        int remaining = m;
        struct mmsghdr *msgp = g_batch.downstream_tx;
        int total_sent = 0;
        int intr_retries = 0;
        while (remaining > 0) {
            int sent = sendmmsg(lsn_sock, msgp, remaining, 0);
            if (sent <= 0) {
                int e = sent < 0 ? errno : EAGAIN;
                if (e == EINTR && ++intr_retries < 3)
                    continue;
                /* A full send buffer affects the whole batch; any other error is reported
                 * for the first datagram only, so drop just that one and send the rest. */
                int dropped = (is_wouldblock(e) || e == EINTR) ? remaining : 1;
                if (diag_enabled) {
                    diag_error(lsn_sock, "sendmmsg", e, msgp->msg_hdr.msg_iov->iov_len, false);
                    diag.send_drops += dropped;
                }
                if (!is_temporary_errno(e)) {
                    g_stats.send_errors++;
                    if (log_ratelimit_ok(&conn->last_addr_warn)) {
                        format_client_addr(&conn->cli_addr, s_addr, sizeof(s_addr));
                        P_LOG_WARN("sendmmsg(client) FAILED for %s:%d: %s, sent=%d/%d, dropped=%d",
                                   s_addr, ntohs(*port_of_sockaddr(&conn->cli_addr)),
                                   strerror(e), total_sent, m, dropped);
                    }
                }
                g_stats.packets_dropped += (uint64_t)dropped;
                remaining -= dropped;
                msgp += dropped;
                continue;
            }
            for (int k = 0; k < sent; k++)
                g_stats.bytes_processed += msgp[k].msg_len;
            total_sent += sent;
            if (diag_enabled)
                diag.client_tx += sent;
            remaining -= sent;
            msgp += sent;
        }
    }
    return;
#else
    char buffer[UDP_PROXY_DGRAM_CAP];
    int r;

    for (;;) {
        r = recv(conn->svr_sock, buffer, sizeof(buffer), 0);
        if (r < 0) {
            if (!is_wouldblock(errno))
                diag_error(conn->svr_sock, "recv", errno, -1, true);
            if (is_temporary_errno(errno))
                break;
            if (is_soft_udp_errno(errno)) {
                g_stats.soft_errors++;
                warn_conn_error(conn, "recv(server)", errno);
                continue;
            }
            log_if_unexpected_errno("recv(server)");
            proxy_conn_put(conn, epfd, "RECV_FATAL");
            break;
        }

        g_now_ts = monotonic_seconds();
        conn->server_packets++;
        if (diag_enabled) {
            diag.server_rx++;
            diag_size(true, (unsigned)r);
        }
        g_stats.packets_processed++;
        proxy_conn_mark_active(conn);

        ssize_t wr = sendto(lsn_sock, buffer, r, 0, (struct sockaddr *)&conn->cli_addr,
                            sizeof_sockaddr(&conn->cli_addr));
        if (wr < 0) {
            diag_error(lsn_sock, "sendto", errno, r, false);
            note_send_failure(conn, "sendto(client)", errno);
        } else {
            if (diag_enabled)
                diag.client_tx++;
            g_stats.bytes_processed += (size_t)wr;
        }

        if (r < (int)sizeof(buffer))
            break;
    }
#endif
}

#ifdef __linux__
static void init_batching_resources(void) {
    for (int i = 0; i < UDP_PROXY_BATCH_SZ; i++) {
        g_batch.rx_iov[i].iov_base = g_batch.payloads[i];
        g_batch.rx_iov[i].iov_len = UDP_PROXY_DGRAM_CAP;
        g_batch.tx_iov[i].iov_base = g_batch.payloads[i];

        g_batch.client_rx[i].msg_hdr.msg_iov = &g_batch.rx_iov[i];
        g_batch.client_rx[i].msg_hdr.msg_iovlen = 1;
        g_batch.client_rx[i].msg_hdr.msg_name = &g_batch.client_addrs[i];
        g_batch.client_rx[i].msg_hdr.msg_namelen = sizeof(g_batch.client_addrs[i]);
        g_batch.client_rx[i].msg_hdr.msg_control = NULL;
        g_batch.server_rx[i].msg_hdr.msg_iov = &g_batch.rx_iov[i];
        g_batch.server_rx[i].msg_hdr.msg_iovlen = 1;

        g_batch.upstream_tx[i].msg_hdr.msg_iov = &g_batch.tx_iov[i];
        g_batch.upstream_tx[i].msg_hdr.msg_iovlen = 1;
        g_batch.downstream_tx[i].msg_hdr.msg_iov = &g_batch.tx_iov[i];
        g_batch.downstream_tx[i].msg_hdr.msg_iovlen = 1;
    }
}
#endif

static void show_help(const char *prog) {
    P_LOG_INFO("Userspace UDP proxy.");
    P_LOG_INFO("Usage:");
    P_LOG_INFO("  %s <local_ip:local_port> <dest_ip:dest_port> [options]", prog);
    P_LOG_INFO("Examples:");
    P_LOG_INFO("  %s 0.0.0.0:10000 10.0.0.1:20000", prog);
    P_LOG_INFO("  %s [::]:10000 [2001:db8::1]:20000", prog);
    P_LOG_INFO("Options:");
    P_LOG_INFO("  -D               log per-second traffic, socket errors and session events");
    P_LOG_INFO("  -F               send IPv4 datagrams without DF: a smaller-MTU hop fragments them");
    P_LOG_INFO("                   instead of dropping them (fallback for a too-large tunnel MTU)");
    P_LOG_INFO("  -t <seconds>     proxy session timeout (default: %u)", DEFAULT_CONN_TIMEOUT_SEC);
    P_LOG_INFO("  -S <bytes>       SO_RCVBUF/SO_SNDBUF for sockets (default: %d = 1MB)",
               UDP_PROXY_SOCKBUF_CAP);
    P_LOG_INFO("  -C <max_conns>   maximum tracked UDP sessions (default: %d)",
               UDP_PROXY_MAX_CONNS);
    P_LOG_INFO("  -B <batch>       Linux recvmmsg/sendmmsg batch size (1..%d, "
               "default: %d)",
               UDP_PROXY_BATCH_SZ, UDP_PROXY_BATCH_SZ);
    P_LOG_INFO("  -H <size>        buckets per session and optional per-IP table (default: %u)",
               DEFAULT_HASH_TABLE_SIZE);
    P_LOG_INFO("Common options: -d (daemon), -r (reuse_addr), -R (reuse_port), "
               "-6 (v6only), -p <pidfile>, -i <max_per_ip>");
}

int main(int argc, char *argv[]) {
    int rc = 1;
    int listen_sock = -1, epfd = -1, i;
    time_t last_check = 0;
    struct epoll_event ev, events[MAX_EVENTS];
    uintptr_t magic_listener = EV_MAGIC_LISTENER;
    bool resources_initialized = false;

    /* Initialize statistics */
    g_stats.start_time = monotonic_seconds();
    g_stats.last_stats_time = g_stats.start_time;

    /* Initialize configuration with defaults */
    memset(&g_cfg, 0, sizeof(g_cfg));
    g_cfg.proxy_conn_timeo = DEFAULT_CONN_TIMEOUT_SEC;
    g_cfg.conn_tbl_hash_size = DEFAULT_HASH_TABLE_SIZE;

    P_LOG_INFO("UDP Forwarder starting up...");

    /* Parse command line arguments */
    int opt;
    while ((opt = getopt(argc, argv, "hdDFvRr6p:i:t:S:C:B:H:")) != -1) {
        switch (opt) {
        case 't': {
            unsigned long v;
            if (parse_ulong_opt(optarg, "-t", &v, 0, 86400UL, g_cfg.proxy_conn_timeo))
                g_cfg.proxy_conn_timeo = (unsigned)v;
            break;
        }
        case 'd':
            g_cfg.daemonize = true;
            break;
        case 'D':
            diag_enabled = true;
            break;
        case 'F':
#ifdef IP_MTU_DISCOVER
            g_clear_df = true;
#else
            P_LOG_WARN("-F is not supported on this platform, ignoring");
#endif
            break;
        case 'v':
            /* verbose, placeholder */
            break;
        case 'R':
            g_cfg.reuse_port = true;
            break;
        case 'r':
            g_cfg.reuse_addr = true;
            break;
        case '6':
            g_cfg.v6only = true;
            break;
        case 'p':
            g_cfg.pidfile = optarg;
            break;
        case 'i': {
            unsigned long v;
            if (parse_ulong_opt(optarg, "-i", &v, 1, INT_MAX, g_cfg.max_per_ip_connections))
                g_cfg.max_per_ip_connections = (int)v;
            break;
        }
        case 'S': {
            long v;
            if (parse_long_opt(optarg, "-S", &v, 4096, 8 << 20, g_sockbuf_cap_runtime))
                g_sockbuf_cap_runtime = (int)v;
            break;
        }
        case 'C': {
            long v;
            if (parse_long_opt(optarg, "-C", &v, 64, 1 << 20, g_conn_pool_capacity))
                g_conn_pool_capacity = (int)v;
            break;
        }
        case 'B': {
#ifdef __linux__
            long v;
            if (parse_long_opt(optarg, "-B", &v, 1, UDP_PROXY_BATCH_SZ, g_batch_sz_runtime))
                g_batch_sz_runtime = (int)v;
#else
            P_LOG_WARN("-B has no effect on non-Linux builds");
#endif
            break;
        }
        case 'H': {
            unsigned long v;
            if (parse_ulong_opt(optarg, "-H", &v, 64, MAX_HASH_TABLE_SIZE, g_cfg.conn_tbl_hash_size))
                g_cfg.conn_tbl_hash_size = (unsigned)v;
            break;
        }
        default:
            show_help(argv[0]);
            return 1;
        }
    }

    /* Validate arguments */
    if (optind > argc - 2) {
        P_LOG_ERR("Missing required arguments");
        show_help(argv[0]);
        return 1;
    }

    /* Parse addresses */
    if (get_sockaddr_inx(argv[optind], &g_cfg.listen_addr, true) != 0) {
        P_LOG_ERR("Failed to parse listen address: %s", argv[optind]);
        return 1;
    }
    if (get_sockaddr_inx(argv[optind + 1], &g_cfg.dst_addr, false) != 0) {
        P_LOG_ERR("Failed to parse destination address: %s", argv[optind + 1]);
        return 1;
    }

    /* Initialize logging */
    openlog("udpfwd", LOG_PID | LOG_PERROR, LOG_DAEMON);

    /* Daemonize if requested */
    if (g_cfg.daemonize) {
        if (do_daemonize() != 0) {
            P_LOG_ERR("Failed to daemonize");
            return 1;
        }

        char log_path[256];
        unsigned short listen_port = ntohs(*port_of_sockaddr(&g_cfg.listen_addr));
        snprintf(log_path, sizeof(log_path), "/var/log/udpfwd_%u.log", listen_port);

        g_state.log_file = fopen(log_path, "a");
        if (!g_state.log_file)
            syslog(LOG_WARNING, "Failed to open log file %s: %s, using syslog", log_path, strerror(errno));
        else
            P_LOG_INFO("UDP forwarder started, logging to %s", log_path);
    }

    /* Create PID file if requested */
    if (g_cfg.pidfile) {
        if (create_pid_file(g_cfg.pidfile) != 0) {
            P_LOG_ERR("Failed to create PID file: %s", g_cfg.pidfile);
            goto cleanup;
        }
    }

    /* Initialize connection pool */
    if (conn_pool_init(&g_conn_pool, g_conn_pool_capacity, sizeof(struct proxy_conn)) < 0) {
        P_LOG_ERR("conn_pool_init: failed");
        goto cleanup;
    }
    resources_initialized = true;

    /* Setup signal handlers */
    if (init_signals() != 0) {
        P_LOG_ERR("setup_shutdown_signals: failed");
        goto cleanup;
    }

    listen_sock = socket(g_cfg.listen_addr.sa.sa_family, SOCK_DGRAM, 0);
    if (listen_sock < 0) {
        P_LOG_ERR("socket(): %s", strerror(errno));
        goto cleanup;
    }

    if (g_cfg.reuse_addr) {
        int on = 1;
        if (setsockopt(listen_sock, SOL_SOCKET, SO_REUSEADDR, &on, sizeof(on)) < 0)
            P_LOG_WARN("setsockopt(SO_REUSEADDR): %s", strerror(errno));
    }

#ifdef SO_REUSEPORT
    if (g_cfg.reuse_port) {
        int on = 1;
        if (setsockopt(listen_sock, SOL_SOCKET, SO_REUSEPORT, &on, sizeof(on)) < 0)
            P_LOG_WARN("setsockopt(SO_REUSEPORT): %s", strerror(errno));
    }
#endif

    if (g_cfg.listen_addr.sa.sa_family == AF_INET6 && g_cfg.v6only) {
        int on = 1;
        (void)setsockopt(listen_sock, IPPROTO_IPV6, IPV6_V6ONLY, &on, sizeof(on));
    }

    if (bind(listen_sock, &g_cfg.listen_addr.sa, sizeof_sockaddr(&g_cfg.listen_addr)) < 0) {
        P_LOG_ERR("bind(): %s", strerror(errno));
        goto cleanup;
    }

    set_nonblock(listen_sock);
    /* Always set socket buffer sizes to optimized default (1MB) */
    set_socket_buffers(listen_sock, g_sockbuf_cap_runtime);
    if (g_clear_df) {
        if (g_cfg.listen_addr.sa.sa_family == AF_INET || !g_cfg.v6only)
            clear_df(listen_sock, "listener");
        if (g_cfg.dst_addr.sa.sa_family == AF_INET)
            P_LOG_INFO("-F: IPv4 datagrams are sent without DF; oversized packets are fragmented"
                       " in the network instead of dropped. Fix the tunnel MTU for best results.");
        else
            P_LOG_WARN("-F has no effect on the IPv6 upstream (IPv6 routers never fragment)");
    }
#ifdef __linux__
    if (diag_enabled) {
        rxq_available = true;
        diag_enable_rxq(listen_sock);
    }
#endif

#ifdef EPOLL_CLOEXEC
    epfd = epoll_create1(EPOLL_CLOEXEC);
    if (epfd < 0 && (errno == ENOSYS || errno == EINVAL))
        epfd = epoll_create(1);
#else
    epfd = epoll_create(1);
#endif
    if (epfd < 0) {
        P_LOG_ERR("epoll_create(): %s", strerror(errno));
        goto cleanup;
    }

    g_conn_tbl_hash_size = g_cfg.conn_tbl_hash_size;
    if (g_cfg.max_per_ip_connections > 0) {
        ip_buckets = calloc(g_conn_tbl_hash_size, sizeof(*ip_buckets));
        if (!ip_buckets) {
            P_LOG_ERR("Failed to allocate per-IP session table");
            goto cleanup;
        }
    }

    bucket_index_fun = is_power_of_two(g_conn_tbl_hash_size) ? proxy_conn_hash_bitwise : proxy_conn_hash_mod;

    conn_tbl_hbase = malloc(sizeof(struct list_head) * g_conn_tbl_hash_size);
    if (!conn_tbl_hbase) {
        P_LOG_ERR("malloc(conn_tbl_hbase): failed");
        goto cleanup;
    }
    for (i = 0; (unsigned)i < g_conn_tbl_hash_size; i++) {
        INIT_LIST_HEAD(&conn_tbl_hbase[i]);
    }

    conn_tbl_len = 0;
    last_check = monotonic_seconds();

#ifdef __linux__
    init_batching_resources();
#endif
    ev.data.ptr = &magic_listener;
    ev.events = EPOLLIN | EPOLLERR | EPOLLHUP;
#ifdef EPOLLEXCLUSIVE
    ev.events |= EPOLLEXCLUSIVE;
#endif
    if (epoll_ctl(epfd, EPOLL_CTL_ADD, listen_sock, &ev) < 0) {
        P_LOG_ERR("epoll_ctl(ADD, listener): %s", strerror(errno));
        rc = 1;
        goto cleanup;
    }

    static time_t last_keepalive_log = 0;
    static uint64_t last_packets_count = 0;
    static uint64_t last_bytes_count = 0;

    if (diag_enabled) {
        char target[INET6_ADDRSTRLEN] = "?";
        format_client_addr(&g_cfg.dst_addr, target, sizeof(target));
        P_LOG_INFO("[DIAG-START] pid=%d listen_port=%d target=[%s]:%d timeout=%u cap=%d",
                   (int)getpid(), diag_local_port(listen_sock), target,
                   ntohs(*port_of_sockaddr(&g_cfg.dst_addr)), g_cfg.proxy_conn_timeo, UDP_PROXY_DGRAM_CAP);
        diag_start_ms = diag_last_ms = diag_ms(CLOCK_MONOTONIC);
    }
    for (;;) {
        time_t current_ts = monotonic_seconds();

        if (g_cfg.proxy_conn_timeo != 0 && (long)(current_ts - last_check) >= MAINT_INTERVAL_SEC) {
            g_now_ts = current_ts;
            proxy_conn_walk_continue(epfd);
            last_check = current_ts;
            if (g_shutdown_requested)
                break;
        }

        print_keepalive_status(&last_keepalive_log, &last_packets_count, &last_bytes_count, current_ts);

        if (g_shutdown_requested)
            break;

        int wait_ms = diag_enabled ? diag_tick(false) : EPOLL_WAIT_TIMEOUT_MS;
        int nfds = epoll_wait(epfd, events, countof(events), wait_ms);
        current_ts = monotonic_seconds();
        g_now_ts = current_ts;

        if (g_shutdown_requested)
            break;

        if (nfds == 0)
            continue;
        if (nfds < 0) {
            if (errno == EINTR || errno == ERESTART)
                continue;
            P_LOG_ERR("epoll_wait(): %s", strerror(errno));
            rc = 1;
            goto cleanup;
        }

        g_pending_evs = events;
        g_pending_nevs = nfds;

        for (i = 0; i < nfds; i++) {
            struct epoll_event *evp = &events[i];
            struct proxy_conn *conn;

            if (!evp->data.ptr)
                continue; /* session released earlier in this batch */

            if (evp->data.ptr == &magic_listener) {
                if (evp->events & (EPOLLERR | EPOLLHUP)) {
                    P_LOG_ERR("listener: EPOLLERR/HUP");
                    rc = 1;
                    goto cleanup;
                }
#ifdef __linux__
                handle_client_data(listen_sock, epfd);
#else
                handle_client_data(listen_sock, epfd);
#endif
            } else {
                conn = evp->data.ptr;

                /* Safety check: connection should have ref_count >= 1 */
                if (unlikely(conn->ref_count < 1)) {
                    char s_addr[INET6_ADDRSTRLEN] = "unknown";
                    if (conn->cli_addr.sa.sa_family == AF_INET ||
                        conn->cli_addr.sa.sa_family == AF_INET6)
                        format_client_addr(&conn->cli_addr, s_addr, sizeof(s_addr));
                    P_LOG_WARN("Event for connection with invalid ref_count=%d (%s). Skipping.",
                               conn->ref_count, s_addr);
                    continue;
                }

                /* EPOLLERR on a connected UDP socket is normally an ICMP error
                 * (e.g. port unreachable); clear it and keep the session. */
                if ((evp->events & EPOLLHUP) ||
                    ((evp->events & EPOLLERR) && !consume_server_sock_error(conn))) {
                    proxy_conn_put(conn, epfd, (evp->events & EPOLLHUP) ? "EPOLLHUP" : "EPOLLERR");
                    continue;
                }

                /* Process server data */
                if (evp->events & EPOLLIN)
                    handle_server_data(conn, listen_sock, epfd);
            }
        }
        g_pending_nevs = 0;
    }

cleanup:
    if (diag_enabled && diag_start_ms)
        diag_tick(true);
    P_LOG_INFO("UDP Forwarder shutting down...");
    
    /* Print final statistics before cleanup */
    if (resources_initialized) {
        print_statistics(g_stats.start_time);
    }
    
    /* Close listening socket */
    if (listen_sock >= 0) {
        P_LOG_DEBUG("Closing listening socket (fd=%d)", listen_sock);
        safe_close(listen_sock);
        listen_sock = -1;
    }
    
    /* Close epoll instance */
    if (epfd >= 0) {
        P_LOG_DEBUG("Closing epoll instance (fd=%d)", epfd);
        epoll_close_comp(epfd);
        epfd = -1;
    }

    /* Clean up hash table */
    if (ip_buckets) {
        for (unsigned bucket = 0; bucket < g_conn_tbl_hash_size; bucket++) {
            struct ip_counter *entry = ip_buckets[bucket];
            while (entry) {
                struct ip_counter *next = entry->next;
                free(entry);
                entry = next;
            }
        }
        free(ip_buckets);
    }
    if (conn_tbl_hbase) {
        P_LOG_DEBUG("Cleaning up connection hash table");
        free(conn_tbl_hbase);
        conn_tbl_hbase = NULL;
    }
    
    /* Clean up connection pool */
    if (resources_initialized) {
        P_LOG_DEBUG("Destroying connection pool");
        conn_pool_destroy(&g_conn_pool);
    }
    
    /* Clean up logging */
    if (g_state.log_file) {
        P_LOG_DEBUG("Closing log file");
        fclose(g_state.log_file);
        g_state.log_file = NULL;
    }
    
    /* Clean up PID file */
    if (g_cfg.pidfile) {
        cleanup_pidfile();
    }
    
    closelog();
    
    P_LOG_INFO("UDP Forwarder shutdown complete");
    return rc;
}
