/* Web portal: esp_http_server, session auth + CSRF, JSON APIs, OTA upload.
 * Fresh code. Handlers never wait for WiFi hardware; long work is queued
 * into wifi_mgr. Portal must never freeze forwarding. */
#include "app.h"
#include "cJSON.h"
#include "esp_app_desc.h"
#include "esp_chip_info.h"
#include "esp_flash.h"
#include "esp_heap_caps.h"
#include "esp_http_server.h"
#include "esp_mac.h"
#include "esp_log.h"
#include "esp_netif.h"
#include "esp_ota_ops.h"
#include "esp_random.h"
#include "esp_system.h"
#include "esp_timer.h"
#include "esp_wifi.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "lwip/sockets.h"
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>

static const char *TAG = "portal";
/* v1.2.0: brownout state owned by main.c; OTA SHA memory in faultlog.c.
   Local externs (app.h owned by parallel change; identical prototypes
   there would be harmless). */
extern volatile bool g_brownout_this_boot;
extern volatile int g_brownout_count;
extern volatile bool g_brownout_tx_capped;
bool faultlog_ota_pending_set(const char *sha_hex, const char *version,
                              const char *part_label);
void faultlog_ota_pending_clear(void);
bool faultlog_ota_failed_get(char *sha, size_t sha_cap,
                             char *version, size_t ver_cap);
/* v1.3.0 diag: plain-text fault/switch log export (faultlog.c). */
int faultlog_text(char *buf, size_t cap, const char *code_filter);
typedef void (*faultlog_line_cb_t)(void *ctx, const char *line);
void faultlog_text_stream(faultlog_line_cb_t cb, void *ctx,
                          const char *code_filter);
extern const uint8_t portal_html_gz_start[] asm("_binary_portal_html_gz_start");
extern const uint8_t portal_html_gz_end[] asm("_binary_portal_html_gz_end");

static httpd_handle_t s_server;
static uint32_t s_last_ok_ms;
static volatile bool s_upload_busy;
static volatile bool s_diag_busy; /* v1.4.1: supervisor must not probe/restart mid-diag */
static bool s_ota_pending;
static const esp_partition_t *s_ota_partition;
static uint32_t s_setup_deadline_ms; /* setup/complete + safe-OTA arm */
static bool s_api_registered;
static int s_handlers_registered;
static volatile bool s_reboot_scheduled;
static volatile bool s_ap_apply_scheduled;
static int s_pending_use_now = -1;
static char s_ota_version[32];
static char s_ota_sha[65];
static size_t s_ota_size;
/* v1.6.2 heap: ONE shared 8192 scratch replaces seven static JSON
   buffers (status 5600 + uplinks 6144 + scan 4096x2 + logs 8192 +
   clients 2048 + blocked 1024 = 31,200 B BSS -> heap for WiFi
   dynamic buffers). Safe: httpd is a single serialized task and
   each handler fills scratch then send_json()s before returning;
   no handler nests into another scratch handler. Kept separate
   (simultaneously live): rst_hist[900] (embedded into status
   scratch by snprintf), s_diag_buf + diag hist/cj (diag_add copies
   hist/cj INTO s_diag_buf), static wifi_status_t copies. */
static char s_portal_scratch[8192];

uint32_t portal_last_ok_ms(void) { return s_last_ok_ms; }
bool portal_busy_upload(void) { return s_upload_busy || s_diag_busy; }
void portal_open_setup_window(void)
{
    s_setup_deadline_ms = now_ms() + 600000; /* BOOT short press: rearm 10 min */
}
void portal_arm_setup_30min(void)
{
    s_setup_deadline_ms = now_ms() + 1800000; /* boot/factory: arm 30 min */
}
bool portal_setup_window_open(void)
{
    /* v1.1.0 balanced setup security: setup PAGE and SCAN are always
       open while unconfigured (never lock out), but setup/COMPLETE is
       armed only 30 min after boot/factory or 10 min after a BOOT
       short press (physical presence). */
    return s_setup_deadline_ms &&
           (int32_t)(s_setup_deadline_ms - now_ms()) > 0;
}
int portal_setup_window_remaining_s(void)
{
    if (!portal_setup_window_open()) return 0;
    return (int)((s_setup_deadline_ms - now_ms()) / 1000);
}
bool portal_api_registered(void) { return s_api_registered; }

/* ---------- sessions ---------- */
#define MAX_SESSIONS 4
typedef struct {
    uint8_t token_hash[32];
    char csrf[33];
    uint32_t created_ms, last_seen_ms;
    bool used;
} session_t;
static session_t s_sessions[MAX_SESSIONS];
typedef struct {
    uint32_t ip;
    int fails;
    uint32_t lock_until_ms;
    uint32_t last_ms;
} login_guard_t;
static login_guard_t s_login_guard[8];
static login_guard_t s_global_guard; /* shared login+reauth global bucket */

static void sha256_of(const void *data, size_t len, uint8_t out[32])
{
    logic_sha256(data, len, out);
}

static void to_hex(const uint8_t *in, int len, char *out)
{
    static const char *hex = "0123456789abcdef";
    for (int i = 0; i < len; i++) {
        out[i * 2] = hex[in[i] >> 4];
        out[i * 2 + 1] = hex[in[i] & 15];
    }
    out[len * 2] = 0;
}

static session_t *find_session(httpd_req_t *req)
{
    char cookie[256] = {0};
    if (httpd_req_get_hdr_value_str(req, "Cookie", cookie, sizeof(cookie)) != ESP_OK)
        return NULL;
    char token[65] = {0};
    bool found = false;
    for (char *seg = cookie; seg && *seg;) {
        while (*seg == ' ' || *seg == ';') seg++;
        char *end = strchr(seg, ';');
        size_t len = end ? (size_t)(end - seg) : strlen(seg);
        if (len == strlen("rp_session=") + 64 &&
            strncmp(seg, "rp_session=", strlen("rp_session=")) == 0) {
            memcpy(token, seg + strlen("rp_session="), 64);
            token[64] = 0;
            found = true;
            break;
        }
        seg = end ? end + 1 : NULL;
    }
    if (!found) return NULL;
    uint8_t hash[32];
    sha256_of(token, strlen(token), hash);
    uint32_t now = now_ms();
    for (int s = 0; s < MAX_SESSIONS; s++) {
        if (!s_sessions[s].used) continue;
        uint8_t diff = 0;
        for (int i = 0; i < 32; i++)
            diff |= (uint8_t)(s_sessions[s].token_hash[i] ^ hash[i]);
        if (diff != 0) continue;
        if (now - s_sessions[s].last_seen_ms > 12u * 3600u * 1000u ||
            now - s_sessions[s].created_ms > 7u * 24u * 3600u * 1000u) {
            s_sessions[s].used = false;
            return NULL;
        }
        s_sessions[s].last_seen_ms = now; /* sliding: never expires in active use */
        return &s_sessions[s];
    }
    return NULL;
}

static bool check_csrf(httpd_req_t *req, session_t *sess)
{
    char tok[64] = {0};
    if (httpd_req_get_hdr_value_str(req, "X-CSRF-Token", tok, sizeof(tok)) != ESP_OK)
        return false;
    if (strlen(tok) != strlen(sess->csrf)) return false;
    uint8_t diff = 0;
    for (size_t i = 0; tok[i]; i++) diff |= (uint8_t)(tok[i] ^ sess->csrf[i]);
    return diff == 0;
}

/* Portal only from AP side by default (not from upstream LAN). */
static bool peer_ip(httpd_req_t *req, uint32_t *out)
{
    int fd = httpd_req_to_sockfd(req);
    struct sockaddr_in peer = {0};
    socklen_t len = sizeof(peer);
    if (fd < 0 || getpeername(fd, (struct sockaddr *)&peer, &len) != 0)
        return false;
    *out = ntohl(peer.sin_addr.s_addr);
    return true;
}

static uint32_t netif_ip_host(void *netif)
{
    esp_netif_ip_info_t info = {0};
    if (!netif || esp_netif_get_ip_info((esp_netif_t *)netif, &info) != ESP_OK)
        return 0;
    return ntohl(info.ip.addr);
}

static void ip4_str(uint32_t ip, char *out, size_t cap)
{
    snprintf(out, cap, "%u.%u.%u.%u", (unsigned)(ip >> 24),
             (unsigned)((ip >> 16) & 255), (unsigned)((ip >> 8) & 255),
             (unsigned)(ip & 255));
}

/* v1.2.0: NO portal interface gate at all (branches and strings
   removed). It locked out real AP clients (subnet move / stale lease /
   peer outside AP /24); admin login + CSRF protect the portal, and
   setup can never lock out. Do not reintroduce. */

static bool host_header_ok(httpd_req_t *req)
{
    /* Host whitelist removed (subnet move locked portal out);
       CSRF token + X-Requested-With + Origin==Host still enforced. */
    (void)req;
    return true;
}

static bool mutation_headers_ok(httpd_req_t *req)
{
    if (!host_header_ok(req)) return false;
    char xrw[32] = {0};
    if (httpd_req_get_hdr_value_str(req, "X-Requested-With", xrw, sizeof(xrw)) != ESP_OK ||
        strcmp(xrw, "XMLHttpRequest") != 0)
        return false;
    char origin[160] = {0};
    if (httpd_req_get_hdr_value_str(req, "Origin", origin, sizeof(origin)) == ESP_OK) {
        char host[96] = {0};
        httpd_req_get_hdr_value_str(req, "Host", host, sizeof(host));
        char want[128];
        snprintf(want, sizeof(want), "http://%s", host);
        if (strcmp(origin, want) != 0) return false;
    }
    return true;
}

static void security_headers(httpd_req_t *req)
{
    httpd_resp_set_hdr(req, "X-Frame-Options", "DENY");
    httpd_resp_set_hdr(req, "X-Content-Type-Options", "nosniff");
    httpd_resp_set_hdr(req, "Referrer-Policy", "no-referrer");
    httpd_resp_set_hdr(req, "Content-Security-Policy",
                       "default-src 'self'; script-src 'unsafe-inline'; "
                       "style-src 'unsafe-inline'; img-src 'self' data:; "
                       "connect-src 'self'; frame-ancestors 'none'");
}

static esp_err_t send_json(httpd_req_t *req, int status, const char *json)
{
    char st[16];
    snprintf(st, sizeof(st), "%d", status);
    httpd_resp_set_status(req, status == 200 ? "200 OK" : st);
    httpd_resp_set_type(req, "application/json");
    httpd_resp_set_hdr(req, "Cache-Control", "no-store");
    security_headers(req);
    s_last_ok_ms = now_ms();
    return httpd_resp_send(req, json, HTTPD_RESP_USE_STRLEN);
}

static esp_err_t send_err(httpd_req_t *req, int status, const char *msg)
{
    char buf[512]; /* room for bilingual (Urdu/English) OTA errors */
    snprintf(buf, sizeof(buf), "{\"error\":\"%s\"}", msg);
    return send_json(req, status, buf);
}

/* Read small JSON body, capped. Caller frees. */
static char *read_body(httpd_req_t *req, int cap)
{
    if (req->content_len <= 0 || req->content_len > cap) return NULL;
    char *buf = malloc(req->content_len + 1);
    if (!buf) return NULL;
    int got = 0;
    uint32_t started = now_ms();
    while (got < req->content_len) {
        if (now_ms() - started > 10000) { free(buf); return NULL; } /* slow-loris deadline */
        int r = httpd_req_recv(req, buf + got, req->content_len - got);
        if (r <= 0) { free(buf); return NULL; }
        got += r;
    }
    buf[got] = 0;
    return buf;
}

static const char *jstr(cJSON *j, const char *key)
{
    cJSON *v = cJSON_GetObjectItem(j, key);
    return (v && cJSON_IsString(v)) ? v->valuestring : "";
}
static int jint(cJSON *j, const char *key, int dflt)
{
    cJSON *v = cJSON_GetObjectItem(j, key);
    return (v && cJSON_IsNumber(v)) ? v->valueint : dflt;
}

/* ---------- handlers ---------- */
static esp_err_t h_root(httpd_req_t *req)
{
    httpd_resp_set_type(req, "text/html; charset=utf-8");
    httpd_resp_set_hdr(req, "Content-Encoding", "gzip");
    httpd_resp_set_hdr(req, "Cache-Control", "no-cache");
    security_headers(req);
    s_last_ok_ms = now_ms();
    return httpd_resp_send(req, (const char *)portal_html_gz_start,
                           portal_html_gz_end - portal_html_gz_start);
}

static esp_err_t h_health(httpd_req_t *req)
{
    char buf[160];
    snprintf(buf, sizeof(buf),
             "{\"ok\":%s,\"api\":%s,\"version\":\"%s\",\"handlers\":%d}",
             s_api_registered ? "true" : "false",
             s_api_registered ? "true" : "false",
             FW_VERSION, s_handlers_registered);
    return send_json(req, s_api_registered ? 200 : 500, buf);
}

static void board_info(char *buf, size_t cap)
{
    esp_chip_info_t chip;
    esp_chip_info(&chip);
    uint32_t flash = 0;
    esp_flash_get_size(NULL, &flash);
    size_t psram = heap_caps_get_total_size(MALLOC_CAP_SPIRAM);
    snprintf(buf, cap, "ESP32 rev %d, flash %u MB, PSRAM %s",
             chip.revision, (unsigned)(flash / (1024 * 1024)),
             psram ? "yes" : "no");
}

static const char *reset_reason_str(void)
{
    switch (esp_reset_reason()) {
    case ESP_RST_POWERON: return "power_on";
    case ESP_RST_SW: return "software";
    case ESP_RST_PANIC: return "panic";
    case ESP_RST_INT_WDT: return "interrupt_watchdog";
    case ESP_RST_TASK_WDT: return "task_watchdog";
    case ESP_RST_WDT: return "watchdog";
    case ESP_RST_BROWNOUT: return "brownout_weak_power";
    case ESP_RST_DEEPSLEEP: return "deep_sleep";
    default: return "unknown";
    }
}

static bool dns_changed_flag(const char *dns)
{
    static char prev[16];
    static uint32_t changed_at_ms;
    if (prev[0] && dns[0] && strcmp(prev, dns) != 0) changed_at_ms = now_ms();
    strlcpy(prev, dns, sizeof(prev));
    return changed_at_ms && now_ms() - changed_at_ms < 120000;
}

static void esc_into(char *dst, size_t cap, const char *src);

static esp_err_t api_status(httpd_req_t *req)
{
    wifi_status_t st;
    wifi_mgr_get_status(&st);
    char board_raw[96], board[160], ssid[128], health[64], reason[160], lease_host[96];
    char phy[64], why[320], advice[320], explain[384], best_ssid[128];
    board_info(board_raw, sizeof(board_raw));
    esc_into(board, sizeof(board), board_raw);
    esc_into(ssid, sizeof(ssid), st.current_ssid);
    esc_into(health, sizeof(health), st.health);
    esc_into(reason, sizeof(reason), st.last_switch_reason);
    esc_into(lease_host, sizeof(lease_host), st.last_lease_host);
    esc_into(phy, sizeof(phy), st.phy);
    esc_into(why, sizeof(why), st.why_reason);
    esc_into(advice, sizeof(advice), st.channel_advice);
    esc_into(explain, sizeof(explain), st.score_explain);
    esc_into(best_ssid, sizeof(best_ssid), st.best_candidate_ssid);
    char last_rst[32] = "", last_cause_raw[40] = "", last_cause[96] = "";
    uint32_t prev_uptime_s = 0;
    faultlog_last_reset(last_rst, sizeof(last_rst), last_cause_raw,
                        sizeof(last_cause_raw), &prev_uptime_s);
    esc_into(last_cause, sizeof(last_cause), last_cause_raw);
    static char rst_hist[900];
    faultlog_reset_history_json(rst_hist, sizeof(rst_hist));
    char *buf = s_portal_scratch;
    snprintf(buf, sizeof(s_portal_scratch),
        "{\"version\":\"%s\",\"build\":\"%s %s\",\"health\":\"%s\",\"setup\":%s,"
        "\"setup_window_open\":%s,\"setup_armed\":%s,\"setup_remaining_s\":%d,\"api_ok\":%s,\"uplink_ssid\":\"%s\",\"rssi\":%d,\"channel\":%d,"
        "\"sta_ip\":\"%s\",\"gateway\":\"%s\",\"dns\":\"%s\",\"dns2\":\"%s\","
        "\"ap_ip\":\"%s\",\"nat_ok\":%s,\"internet_ok\":%s,\"dns_ok\":%s,"
        "\"captive\":%s,\"latency_gw_ms\":%d,\"latency_net_ms\":%d,\"loss_pct\":%d,"
        "\"clients\":%d,\"uptime_s\":%u,\"switch_count\":%u,\"last_switch_reason\":\"%s\","
        "\"last_switch_gap_ms\":%u,\"board\":\"%s\",\"heap_free\":%u,\"heap_largest\":%u,"
        "\"reset_reason\":\"%s\",\"safe_mode\":%s,\"throughput_kbps\":%u,\"throughput_est_kbps\":%u,\"dns_changed\":%s,"
        "\"dhcp_offer_ok\":%s,\"last_lease_ip\":\"%s\",\"last_lease_host\":\"%s\",\"last_lease_age_s\":%d,"
        "\"phy\":\"%s\",\"bandwidth_mhz\":%d,\"secondary_channel\":%d,"
        "\"tx_power_qdbm\":%d,\"tx_power_dbm\":%.2f,\"score\":%d,\"degraded\":%s,\"degraded_reason\":\"%s\","
        "\"why_reason\":\"%s\",\"channel_advice\":\"%s\",\"next_scan_s\":%d,"
        "\"ap_client_rssi\":%d,\"brownout_this_boot\":%s,\"brownout_count\":%d,"
        "\"brownout_tx_capped\":%s,\"power_warning\":\"%s\","
        "\"score_explain\":\"%s\",\"score_signal\":%d,\"score_throughput\":%d,\"score_latency\":%d,\"score_reliability\":%d,\"score_internet\":%d,\"score_channel\":%d,\"current_uplink\":%d,\"pin\":%d,\"best_candidate\":%d,\"best_candidate_ssid\":\"%s\",\"best_candidate_score\":%d,\"best_candidate_rssi\":%d,\"hist_throughput_kbps\":%u,\"hist_latency_ms\":%d,\"hist_success_pct\":%d,"
        "\"last_restart_reason\":\"%s\",\"last_restart_cause\":\"%s\",\"prev_uptime_s\":%u,"
        "\"reset_history\":%s,\"ap_up\":%s,\"ap_channel\":%d,\"ap_recoveries\":%u}",
        FW_VERSION, __DATE__, __TIME__, health,
        g_cfg.configured ? "false" : "true",
        portal_setup_window_open() ? "true" : "false",
        portal_setup_window_open() ? "true" : "false",
        portal_setup_window_remaining_s(),
        s_api_registered ? "true" : "false",
        ssid, st.rssi, st.channel, st.sta_ip, st.gateway, st.dns, st.dns2,
        st.ap_ip, st.nat_ok ? "true" : "false",
        st.internet_ok ? "true" : "false", st.dns_ok ? "true" : "false",
        st.captive_suspected ? "true" : "false",
        st.latency_gw_ms, st.latency_net_ms, st.loss_pct,
        st.ap_clients, (unsigned)wifi_mgr_uptime_s(), (unsigned)st.switch_count,
        reason, (unsigned)st.last_switch_gap_ms, board,
        (unsigned)esp_get_free_heap_size(),
        (unsigned)heap_caps_get_largest_free_block(MALLOC_CAP_DEFAULT),
        reset_reason_str(), g_safe_mode ? "true" : "false",
        (unsigned)st.throughput_kbps, (unsigned)st.throughput_kbps, dns_changed_flag(st.dns) ? "true" : "false",
        st.dhcp_offer_ok ? "true" : "false",
        st.last_lease_ip, lease_host, st.last_lease_age_s,
        phy, st.bandwidth_mhz, st.secondary_channel,
        st.tx_power_qdbm, st.tx_power_qdbm / 4.0, st.score,
        st.degraded ? "true" : "false", st.degraded_reason,
        why, advice, st.next_scan_s,
        st.ap_client_rssi, g_brownout_this_boot ? "true" : "false",
        g_brownout_count, g_brownout_tx_capped ? "true" : "false",
        g_brownout_this_boot ? "weak_power_brownout_tx_capped" : "",
        explain, st.score_signal, st.score_throughput, st.score_latency,
        st.score_reliability, st.score_internet, st.score_channel,
        st.current_uplink, g_cfg.pin_index, st.best_candidate, best_ssid,
        st.best_candidate_score, st.best_candidate_rssi,
        (unsigned)st.hist_throughput_kbps, st.hist_latency_ms, st.hist_success_pct,
        last_rst, last_cause, (unsigned)prev_uptime_s, rst_hist,
        st.ap_up ? "true" : "false", st.ap_channel,
        (unsigned)st.ap_recoveries);
    return send_json(req, 200, buf);
}

/* ---------- GET /api/diag (v1.3.0): one-click-copy diagnostic log ----------
 * text/plain full report for support: version/uptime/heap, uplink
 * SSID/BSSID/channel/RSSI/TX/HT, STA IP/gateway/DNS, AP SSID/IP, DHCP
 * gateway/DNS offered, clients (MAC/IP/host/RSSI), NAT state, switch
 * history, fault log, config summary. NEVER includes passwords,
 * tokens or hashes (only "password set: yes/no" per uplink).
 * Auth: routed through api_dispatch exactly like /api/status, i.e.
 * login session required and setup must be complete (403 while
 * unconfigured, same as status; /health stays the public probe).
 * GET only, no CSRF needed (read-only, like status/logs).
 * No silent failure: allocation failure is a plain-text 500, any
 * unavailable field says so in-band, truncation is marked. */
/* v1.4.1 ROOT CAUSE (Copy Log restart): api_dispatch frame 3904 B +
 * api_diag frame 2880 B + httpd internals = ~7008 B of the 8192 B
 * httpd stack; nested vsnprintf/cJSON/send overflowed -> canary
 * panic -> reboot. Fix: streaming bounded output (static 2 KB
 * buffer, chunked send, yield per flush), no 16 KB malloc, no
 * cJSON re-parse, no float printf, big locals static (httpd is a
 * single serialized task), httpd stack 8192 -> 16384. A portal
 * action must never reboot the board. */
#define DIAG_BUF_CAP 2048
typedef struct {
    httpd_req_t *req;
    size_t len;
    bool err;
} diag_out_t;
static char s_diag_buf[DIAG_BUF_CAP];

static void diag_flush(diag_out_t *d)
{
    if (d->err || d->len == 0) { d->len = 0; return; }
    if (httpd_resp_send_chunk(d->req, s_diag_buf, (ssize_t)d->len) != ESP_OK)
        d->err = true;
    d->len = 0;
    vTaskDelay(1); /* yield: supervisor/idle/watchdog breathe */
}

static void diag_add(diag_out_t *d, const char *fmt, ...)
    __attribute__((format(printf, 2, 3)));
static void diag_add(diag_out_t *d, const char *fmt, ...)
{
    if (d->err) return;
    for (int attempt = 0; attempt < 2; attempt++) {
        size_t room = DIAG_BUF_CAP - d->len;
        va_list ap;
        va_start(ap, fmt);
        int n = vsnprintf(s_diag_buf + d->len, room, fmt, ap);
        va_end(ap);
        if (n < 0) { d->err = true; return; }
        if ((size_t)n < room) { d->len += (size_t)n; return; }
        if (attempt == 0 && d->len > 0) { diag_flush(d); continue; }
        /* single line longer than buffer: send truncated line */
        d->len = DIAG_BUF_CAP - 1;
        s_diag_buf[d->len++] = '\n';
        diag_flush(d);
        return;
    }
}

/* SSIDs/hostnames are attacker-controlled bytes: strip controls so
   they cannot inject fake report lines. */
static void diag_clean(char *dst, size_t cap, const char *src)
{
    size_t o = 0;
    for (size_t i = 0; src && src[i] && o + 1 < cap; i++) {
        unsigned char c = (unsigned char)src[i];
        dst[o++] = (c < 0x20 || c == 0x7F) ? '.' : (char)c;
    }
    dst[o] = 0;
}

static void diag_line_cb(void *ctx, const char *line)
{
    diag_add((diag_out_t *)ctx, "%s", line);
}

static void diag_faultlog(diag_out_t *d, const char *code_filter)
{
    if (d->err) return;
    faultlog_text_stream(diag_line_cb, d, code_filter);
}

static esp_err_t api_diag(httpd_req_t *req)
{
    s_diag_busy = true; /* supervisor probe/restart exempt, like OTA */
    httpd_resp_set_status(req, "200 OK");
    httpd_resp_set_type(req, "text/plain; charset=utf-8");
    httpd_resp_set_hdr(req, "Cache-Control", "no-store");
    security_headers(req);
    diag_out_t d = { .req = req, .len = 0, .err = false };

    static wifi_status_t st; /* ~1.2 KB: off the httpd stack */
    wifi_mgr_get_status(&st);
    char board[96], clean[160], clean2[160];
    board_info(board, sizeof(board));
    uint32_t up = wifi_mgr_uptime_s();

    diag_add(&d, "ESP32 repeater diagnostic report (passwords never included)\n");
    diag_add(&d, "firmware: v%s (build %s %s)\n", FW_VERSION, __DATE__, __TIME__);
    diag_add(&d, "board: %s\n", board);
    diag_add(&d, "uptime: %u s (%u h %u m)\n", (unsigned)up,
             (unsigned)(up / 3600), (unsigned)((up % 3600) / 60));
    diag_add(&d, "heap_free: %u  heap_largest_block: %u  heap_min_free: %u\n",
             (unsigned)esp_get_free_heap_size(),
             (unsigned)heap_caps_get_largest_free_block(MALLOC_CAP_DEFAULT),
             (unsigned)esp_get_minimum_free_heap_size());
    diag_add(&d, "heap_min_context: uptime=%us fw_pps=%u nat=%d clients=%d\n",
             (unsigned)st.heap_min_uptime_s,
             (unsigned)st.heap_min_fw_pps, st.heap_min_nat,
             st.heap_min_clients);
    {
        /* v1.5.0 stack high-water (min free bytes; <512 = warn) */
        const char *names[] = {"httpd","wifi_mgr","supervisor","boot_btn","led","tcpip"};
        diag_add(&d, "stack_min_free:");
        for (int i = 0; i < 6; i++) {
            TaskHandle_t th = xTaskGetHandle(names[i]);
            if (th) diag_add(&d, " %s=%u", names[i],
                             (unsigned)uxTaskGetStackHighWaterMark(th));
            else diag_add(&d, " %s=n/a", names[i]);
        }
        diag_add(&d, "\n");
    }
    diag_add(&d, "nat_timeouts: udp=120s icmp=60s table=256\n");
    diag_add(&d, "reset_reason: %s  safe_mode: %s  configured: %s\n",
             reset_reason_str(), g_safe_mode ? "yes" : "no",
             g_cfg.configured ? "yes" : "no");
    diag_add(&d, "portal_handlers: %d registered, api_ok: %s\n",
             s_handlers_registered, s_api_registered ? "yes" : "NO");
    diag_add(&d, "brownout_this_boot: %s  brownout_count: %d  tx_capped: %s\n",
             g_brownout_this_boot ? "yes" : "no", g_brownout_count,
             g_brownout_tx_capped ? "yes" : "no");
    {
        char last_rst[32] = "", last_cause[40] = "";
        uint32_t prev_up = 0;
        faultlog_last_reset(last_rst, sizeof(last_rst), last_cause,
                            sizeof(last_cause), &prev_up);
        diag_clean(clean, sizeof(clean), last_cause);
        diag_add(&d, "last_restart: reason=%s prev_uptime=%us cause=%s\n",
                 last_rst, (unsigned)prev_up,
                 clean[0] ? clean : "(none recorded)");
    }
    diag_add(&d, "\n[reset history - last boots, survives reboot]\n");
    {
        static char hist[768];
        int hn = faultlog_reset_history_text(hist, sizeof(hist));
        if (hn > 0) diag_add(&d, "%s", hist);
        else diag_add(&d, "(reset history unavailable)\n");
    }
    diag_clean(clean, sizeof(clean), st.health);
    diag_clean(clean2, sizeof(clean2), st.why_reason);
    diag_add(&d, "health: %s  score: %d  degraded: %s (%s)\n", clean,
             st.score, st.degraded ? "yes" : "no",
             st.degraded_reason[0] ? st.degraded_reason : "none");
    diag_add(&d, "why: %s\n", clean2);
    diag_clean(clean, sizeof(clean), st.channel_advice);
    diag_add(&d, "channel_advice: %s\n", clean);

    diag_add(&d, "\n[uplink]\n");
    diag_clean(clean, sizeof(clean), st.current_ssid);
    diag_add(&d, "ssid: %s\n", clean[0] ? clean : "(none)");
    wifi_ap_record_t ap;
    esp_err_t ap_err = esp_wifi_sta_get_ap_info(&ap);
    if (ap_err == ESP_OK) {
        diag_add(&d, "bssid: %02x:%02x:%02x:%02x:%02x:%02x  authmode: %d\n",
                 ap.bssid[0], ap.bssid[1], ap.bssid[2],
                 ap.bssid[3], ap.bssid[4], ap.bssid[5], (int)ap.authmode);
    } else {
        diag_add(&d, "bssid: unavailable (not connected: %s)\n",
                 esp_err_to_name(ap_err));
    }
    diag_add(&d, "channel: %d  secondary_channel: %d  bandwidth: HT%d  phy: %s\n",
             st.channel, st.secondary_channel, st.bandwidth_mhz, st.phy);
    diag_add(&d, "rssi: %d dBm  tx_power: %d.%02d dBm (%d qdBm, legal max for country)\n",
             st.rssi, st.tx_power_qdbm / 4,
             (st.tx_power_qdbm % 4) * 25, st.tx_power_qdbm);
    diag_add(&d, "current_uplink_index: %d  pin_index: %d (-1=auto)\n",
             st.current_uplink, g_cfg.pin_index);
    diag_add(&d, "sta_connected: %s  sta_has_ip: %s\n",
             st.sta_connected ? "yes" : "no", st.sta_has_ip ? "yes" : "no");
    diag_add(&d, "sta_ip: %s  gateway: %s\n",
             st.sta_ip[0] ? st.sta_ip : "(none)",
             st.gateway[0] ? st.gateway : "(none)");
    diag_add(&d, "dns: %s  dns2: %s  dns_ok: %s\n",
             st.dns[0] ? st.dns : "(none)", st.dns2[0] ? st.dns2 : "(none)",
             st.dns_ok ? "yes" : "no");
    diag_add(&d, "internet_ok: %s  captive_suspected: %s  latency_gw_ms: %d"
                 "  latency_net_ms: %d  loss_pct: %d\n",
             st.internet_ok ? "yes" : "no",
             st.captive_suspected ? "yes" : "no",
             st.latency_gw_ms, st.latency_net_ms, st.loss_pct);
    diag_add(&d, "throughput_est_kbps: %u  next_scan_s: %d\n",
             (unsigned)st.throughput_kbps, st.next_scan_s);
    diag_add(&d, "fault: %s  ladder_stage: %d  board_net_ok: %s  client_path_ok: %s\n",
             st.fault_class, st.ladder_stage,
             st.board_net_ok ? "yes" : "no",
             st.client_path_ok ? "yes" : "no");
    diag_add(&d, "fw_pps: %u  nat_active: %d  throughput_est_kbps: %u\n",
             (unsigned)st.fw_pps, st.nat_active,
             (unsigned)st.throughput_kbps);
    diag_add(&d, "switch_timing detect_ms:%u connect_ms:%u dhcp_ms:%u validate_ms:%u channel_changed:%s deauth:%s\n",
             (unsigned)st.detect_ms, (unsigned)st.connect_ms,
             (unsigned)st.dhcp_ms, (unsigned)st.validate_ms,
             st.channel_changed ? "yes" : "no",
             st.deauth_done ? "yes" : "no");

    diag_add(&d, "\n[repeater AP + DHCP + NAT]\n");
    diag_clean(clean, sizeof(clean), g_cfg.ap_ssid);
    diag_add(&d, "ap_ssid: %s  hide_ssid: %s  max_clients: %d\n", clean,
             g_cfg.hide_ssid ? "yes" : "no", g_cfg.max_clients);
    char actual_ap[16];
    ip4_str(netif_ip_host(wifi_mgr_ap_netif()), actual_ap, sizeof(actual_ap));
    diag_add(&d, "ap_ip: %s  ap_ip_actual_netif: %s\n",
             st.ap_ip[0] ? st.ap_ip : "(none)", actual_ap);
    diag_add(&d, "dhcp_offered_gateway: %s  dhcp_offered_dns: %s  dns2: %s"
                 "  offer_applied: %s\n",
             st.ap_ip[0] ? st.ap_ip : "(none)",
             st.dns[0] ? st.dns : "(none, no uplink)",
             st.dns2[0] ? st.dns2 : "(none)",
             st.dhcp_offer_ok ? "yes" : "NO");
    diag_clean(clean, sizeof(clean), st.last_lease_host);
    diag_add(&d, "last_lease_ip: %s  last_lease_host: %s  last_lease_age_s: %d\n",
             st.last_lease_ip[0] ? st.last_lease_ip : "(none)",
             clean[0] ? clean : "(none)", st.last_lease_age_s);
    diag_add(&d, "nat: %s\n", st.nat_ok ? "on" : "OFF");
    diag_add(&d, "ap_up: %s  ap_channel: %d  ap_recoveries: %u\n",
             st.ap_up ? "yes" : "NO", st.ap_channel,
             (unsigned)st.ap_recoveries);
    diag_add(&d, "clients_connected: %d  weakest_client_rssi: %d\n",
             st.ap_clients, st.ap_client_rssi);

    diag_add(&d, "\n[clients]\n");
    {
        static char cj[1024]; /* raw JSON, no cJSON re-parse (stack) */
        wifi_mgr_clients_json(cj, sizeof(cj));
        diag_add(&d, "%s\n", cj[0] ? cj : "(client list unavailable)");
    }

    diag_add(&d, "\n[switch history]\n");
    diag_clean(clean, sizeof(clean), st.last_switch_reason);
    diag_add(&d, "switch_count: %u  last_switch_reason: %s"
                 "  last_switch_gap_ms: %u\n",
             (unsigned)st.switch_count, clean[0] ? clean : "(none)",
             (unsigned)st.last_switch_gap_ms);
    diag_faultlog(&d, "switch");

    diag_add(&d, "\n[config summary - no passwords]\n");
    diag_clean(clean, sizeof(clean), g_cfg.country);
    diag_add(&d, "country: %s  sensitivity: %d  mode: %d  led_mode: %d"
                 "  language: %d\n",
             clean, g_cfg.sensitivity, g_cfg.mode, g_cfg.led_mode,
             g_cfg.language);
    diag_add(&d, "ht20_only: %d  tx_power_dbm_cfg: %d (0=max legal)"
                 "  ap_subnet_octet: %d\n",
             g_cfg.ht20_only, g_cfg.tx_power_dbm, g_cfg.ap_subnet_octet);
    diag_add(&d, "portal_from_uplink: %d  refresh_clients_on_switch: %d\n",
             g_cfg.portal_from_uplink, g_cfg.refresh_clients_on_switch);
    diag_add(&d, "saved uplinks:\n");
    bool any_uplink = false;
    for (int i = 0; i < MAX_UPLINKS; i++) {
        uplink_cfg_t *u = &g_cfg.uplinks[i];
        if (!u->ssid[0]) continue;
        any_uplink = true;
        diag_clean(clean, sizeof(clean), u->ssid);
        diag_add(&d, "  [%d] %s enabled=%d priority=%d metered=%d hidden=%d"
                     " password_set=%s last_rssi=%d last_channel=%d"
                     " ok=%u fail=%u\n",
                 i, clean, u->enabled, u->priority, u->metered, u->hidden,
                 u->password[0] ? "yes" : "no (open/imported)",
                 u->last_rssi, u->last_channel,
                 (unsigned)u->ok_count, (unsigned)u->fail_count);
    }
    if (!any_uplink) diag_add(&d, "  (none saved)\n");
    int res_count = 0, deny_count = 0;
    for (int i = 0; i < MAX_RESERVATIONS; i++)
        if (logic_mac_usable(g_cfg.reservations[i].mac)) res_count++;
    for (int i = 0; i < MAX_DENYLIST; i++)
        if (logic_mac_usable(g_cfg.denylist[i])) deny_count++;
    diag_add(&d, "reservations: %d  blocked_macs: %d\n", res_count, deny_count);
    for (int i = 0; i < MAX_RESERVATIONS; i++) {
        reservation_t *r = &g_cfg.reservations[i];
        if (!logic_mac_usable(r->mac)) continue;
        diag_clean(clean, sizeof(clean), r->name);
        diag_add(&d, "  reservation %02x:%02x:%02x:%02x:%02x:%02x"
                     " last_octet=%d name=%s\n",
                 r->mac[0], r->mac[1], r->mac[2], r->mac[3], r->mac[4],
                 r->mac[5], r->last_octet, clean);
    }
    for (int i = 0; i < MAX_DENYLIST; i++) {
        if (!logic_mac_usable(g_cfg.denylist[i])) continue;
        diag_add(&d, "  blocked %02x:%02x:%02x:%02x:%02x:%02x\n",
                 g_cfg.denylist[i][0], g_cfg.denylist[i][1],
                 g_cfg.denylist[i][2], g_cfg.denylist[i][3],
                 g_cfg.denylist[i][4], g_cfg.denylist[i][5]);
    }

    diag_add(&d, "\n[fault log - oldest first, survives reboot]\n");
    diag_faultlog(&d, NULL);
    diag_add(&d, "\n[end of diagnostic report]\n");
    diag_flush(&d);
    esp_err_t err = d.err ? ESP_FAIL
                          : httpd_resp_send_chunk(req, NULL, 0);
    if (err != ESP_OK)
        ESP_LOGE(TAG, "diag send failed: %s", esp_err_to_name(err));
    else
        s_last_ok_ms = now_ms();
    s_diag_busy = false;
    return err;
}

static esp_err_t api_session(httpd_req_t *req)
{
    session_t *sess = find_session(req);
    char buf[512];
    snprintf(buf, sizeof(buf),
             "{\"version\":\"%s\",\"setup\":%s,\"setup_window_open\":%s,"
             "\"setup_armed\":%s,\"setup_remaining_s\":%d,"
             "\"authenticated\":%s,\"csrf\":\"%s\","
             "\"safe_mode\":%s,\"language\":%d,\"api_ok\":%s}",
             FW_VERSION, g_cfg.configured ? "false" : "true",
             portal_setup_window_open() ? "true" : "false",
             portal_setup_window_open() ? "true" : "false",
             portal_setup_window_remaining_s(),
             sess ? "true" : "false", sess ? sess->csrf : "",
             g_safe_mode ? "true" : "false", g_cfg.language,
             s_api_registered ? "true" : "false");
    return send_json(req, 200, buf);
}

static login_guard_t *login_guard_for(httpd_req_t *req)
{
    uint32_t ip = 0;
    peer_ip(req, &ip);
    uint32_t now = now_ms();
    login_guard_t *oldest = &s_login_guard[0];
    for (int i = 0; i < 8; i++) {
        if (s_login_guard[i].ip == ip) {
            /* do not touch last_ms here: guard_decay() needs the old
               value to see quiet time, else fails never decay */
            return &s_login_guard[i];
        }
        if (!s_login_guard[i].ip) {
            s_login_guard[i].ip = ip;
            s_login_guard[i].last_ms = now;
            return &s_login_guard[i];
        }
        if (s_login_guard[i].last_ms < oldest->last_ms) oldest = &s_login_guard[i];
    }
    memset(oldest, 0, sizeof(*oldest));
    oldest->ip = ip;
    oldest->last_ms = now;
    return oldest;
}

static void guard_decay(login_guard_t *g, uint32_t now)
{
    if (g->last_ms && now - g->last_ms > 600000 && /* 10 min quiet: decay */
        (int32_t)(g->lock_until_ms - now) <= 0) {
        g->fails = 0;
        g->lock_until_ms = 0;
    }
    g->last_ms = now;
}
static bool guard_locked(login_guard_t *g)
{
    return (int32_t)(g->lock_until_ms - now_ms()) > 0;
}
static void guard_record_fail(login_guard_t *g, const char *what)
{
    g->fails++;
    if (g->fails >= 5) {
        int shift = g->fails - 5;
        if (shift > 4) shift = 4;
        g->lock_until_ms = now_ms() + (60000u << shift);
        faultlog_add("login_lockout", what);
    }
}
/* Shared login + reauth guard: per-IP bucket AND one global bucket, so
   rotating IPs / switching login<->reauth cannot bypass the lockout. */
static bool auth_guard_locked(httpd_req_t *req)
{
    uint32_t now = now_ms();
    login_guard_t *g = login_guard_for(req);
    guard_decay(g, now);
    guard_decay(&s_global_guard, now);
    return guard_locked(g) || guard_locked(&s_global_guard);
}
static void auth_guard_fail(httpd_req_t *req)
{
    guard_record_fail(login_guard_for(req),
                      "failed admin logins from one device");
    guard_record_fail(&s_global_guard, "failed admin logins (global)");
}
static void auth_guard_success(httpd_req_t *req)
{
    login_guard_t *g = login_guard_for(req);
    g->fails = 0; g->lock_until_ms = 0;
    s_global_guard.fails = 0; s_global_guard.lock_until_ms = 0;
}
void portal_clear_login_guard(void)
{
    memset(s_login_guard, 0, sizeof(s_login_guard));
    memset(&s_global_guard, 0, sizeof(s_global_guard));
    ESP_LOGI(TAG, "login guard cleared by BOOT button");
}
/* Reauth for sensitive actions, through the same guard. */
static bool reauth_ok(httpd_req_t *req, const char *pw)
{
    if (auth_guard_locked(req)) return false;
    if (config_check_admin_password(pw)) {
        auth_guard_success(req);
        return true;
    }
    auth_guard_fail(req);
    return false;
}

static esp_err_t api_login(httpd_req_t *req)
{
    if (!g_cfg.configured)
        return send_err(req, 403, "setup not complete: finish setup first");
    if (auth_guard_locked(req))
        return send_err(req, 429, "too many tries, wait a little or press BOOT briefly");
    char *body = read_body(req, 1024);
    if (!body) return send_err(req, 400, "bad request");
    cJSON *j = cJSON_Parse(body);
    bool ok = j && config_check_admin_password(jstr(j, "password"));
    if (j) cJSON_Delete(j);
    free(body);
    if (!ok) {
        auth_guard_fail(req);
        return send_err(req, 401, "wrong password");
    }
    auth_guard_success(req);
    int slot = 0;
    for (int i = 0; i < MAX_SESSIONS; i++) {
        if (!s_sessions[i].used) { slot = i; break; }
        if (s_sessions[i].last_seen_ms < s_sessions[slot].last_seen_ms) slot = i;
    }
    uint8_t raw[32];
    esp_fill_random(raw, sizeof(raw));
    char token[65];
    to_hex(raw, 32, token);
    sha256_of(token, strlen(token), s_sessions[slot].token_hash);
    uint8_t csrf_raw[16];
    esp_fill_random(csrf_raw, sizeof(csrf_raw));
    to_hex(csrf_raw, 16, s_sessions[slot].csrf);
    s_sessions[slot].created_ms = s_sessions[slot].last_seen_ms = now_ms();
    s_sessions[slot].used = true;
    char cookie[160];
    snprintf(cookie, sizeof(cookie),
             "rp_session=%s; HttpOnly; SameSite=Strict; Path=/", token);
    httpd_resp_set_hdr(req, "Set-Cookie", cookie);
    char buf[160];
    snprintf(buf, sizeof(buf), "{\"ok\":true,\"csrf\":\"%s\"}", s_sessions[slot].csrf);
    return send_json(req, 200, buf);
}

static void esc_into(char *dst, size_t cap, const char *src)
{
    size_t o = 0;
    for (size_t i = 0; src[i] && o + 7 < cap; i++) {
        unsigned char c = (unsigned char)src[i];
        if (c == '"' || c == '\\') { dst[o++] = '\\'; dst[o++] = (char)c; }
        else if (c < 0x20 || c == 0x7F)
            o += (size_t)snprintf(dst + o, cap - o, "\\u%04x", c);
        else if (c < 0x80) dst[o++] = (char)c;
        else {
            int n = logic_utf8_seq_len((const unsigned char *)src + i);
            if (n <= 0) o += (size_t)snprintf(dst + o, cap - o, "\\ufffd");
            else { memcpy(dst + o, src + i, (size_t)n); o += (size_t)n; i += (size_t)n - 1; }
        }
    }
    dst[o] = 0;
}

/* v1.5.4 visibility: every saved uplink with live/last RSSI, score,
   last-measured latency/throughput/success so the portal can say in
   plain words why auto did/did not pick it. score=-1 / latency=-1 /
   throughput=0 / success=-1 mean "not measured/seen yet", never 0.
   rssi is live only for the current uplink (rssi_live); others carry
   last known RSSI and the UI overlays the freshest scan RSSI from
   /api/scan. No passwords. Static buf: 12 uplinks x ~300 B worst. */
static esp_err_t api_uplinks_get(httpd_req_t *req)
{
    static wifi_status_t st; /* ~1.2 KB: keep off httpd stack */
    wifi_mgr_get_status(&st);
    char *buf = s_portal_scratch;
    size_t o = 0;
    o += (size_t)snprintf(buf + o, sizeof(s_portal_scratch) - o,
        "{\"sensitivity\":%d,\"pin\":%d,\"current\":%d,"
        "\"current_score\":%d,\"next_scan_s\":%d,\"scanning\":%s,"
        "\"best_candidate\":%d,\"uplinks\":[",
        g_cfg.sensitivity, g_cfg.pin_index, st.current_uplink,
        st.score, st.next_scan_s, st.scanning ? "true" : "false",
        st.best_candidate);
    bool first = true;
    for (int i = 0; i < MAX_UPLINKS; i++) {
        uplink_cfg_t *u = &g_cfg.uplinks[i];
        if (!u->ssid[0]) continue;
        char ssid[128];
        esc_into(ssid, sizeof(ssid), u->ssid);
        bool cur = st.current_uplink == i;
        const uplink_hist_t *h = &st.uplink_hist[i];
        int latency = h->net_rtt_ewma_ms >= 0 ? (int)h->net_rtt_ewma_ms
                                              : (int)h->gw_rtt_ewma_ms;
        /* NOTE: index in array is config index; portal uses config index via id field */
        int n = snprintf(buf + o, sizeof(s_portal_scratch) - o,
            "%s{\"id\":%d,\"ssid\":\"%s\",\"current\":%s,\"pinned\":%s,\"priority\":%d,"
            "\"metered\":%s,\"enabled\":%s,\"hidden\":%s,\"rssi\":%d,\"rssi_live\":%s,"
            "\"channel\":%d,\"score\":%d,\"latency_ms\":%d,\"throughput_kbps\":%u,"
            "\"success_pct\":%d,\"samples\":%u,\"disconnects\":%u,\"ok\":%u,\"fail\":%u}",
            first ? "" : ",", i, ssid,
            cur ? "true" : "false",
            g_cfg.pin_index == i ? "true" : "false",
            u->priority, u->metered ? "true" : "false",
            u->enabled ? "true" : "false", u->hidden ? "true" : "false",
            cur && st.rssi ? st.rssi : u->last_rssi,
            cur && st.rssi ? "true" : "false",
            cur && st.channel ? st.channel : u->last_channel,
            st.uplink_score[i], latency,
            (unsigned)h->throughput_kbps_ewma,
            (int)h->success_pct_ewma, (unsigned)h->samples,
            (unsigned)h->disconnects,
            (unsigned)u->ok_count, (unsigned)u->fail_count);
        if (n < 0 || o + (size_t)n + 3 >= sizeof(s_portal_scratch)) break;
        o += (size_t)n;
        first = false;
    }
    o += (size_t)snprintf(buf + o, sizeof(s_portal_scratch) - o, "]}");
    return send_json(req, 200, buf);
}

static esp_err_t api_uplink_add(httpd_req_t *req, cJSON *j)
{
    const char *ssid = jstr(j, "ssid");
    const char *pw = jstr(j, "password");
    if (!logic_valid_ssid(ssid)) return send_err(req, 400, "WiFi name must be 1-32 characters");
    if (!logic_valid_password(pw)) return send_err(req, 400, "WiFi password must be empty (open) or 8-63 characters");
    app_config_t *cand = config_candidate_begin();
    int slot = -1;
    for (int i = 0; i < MAX_UPLINKS; i++)
        if (strcmp(cand->uplinks[i].ssid, ssid) == 0) slot = i;
    if (slot < 0)
        for (int i = 0; i < MAX_UPLINKS; i++)
            if (!cand->uplinks[i].ssid[0]) { slot = i; break; }
    if (slot < 0)
        return send_err(req, 409, "saved WiFi list is full (12)");
    uplink_cfg_t *u = &cand->uplinks[slot];
    uint32_t ok = u->ok_count, fail = u->fail_count;
    int8_t last_rssi = u->last_rssi ? u->last_rssi : -90;
    uint8_t last_channel = u->last_channel;
    memset(u, 0, sizeof(*u));
    strlcpy(u->ssid, ssid, sizeof(u->ssid));
    strlcpy(u->password, pw, sizeof(u->password));
    u->enabled = 1;
    u->priority = (uint8_t)logic_clamp_int(jint(j, "priority", 5), 0, 10);
    u->metered = jint(j, "metered", 0) ? 1 : 0;
    u->hidden = jint(j, "hidden", 0) ? 1 : 0;
    u->ok_count = ok;
    u->fail_count = fail;
    u->last_rssi = last_rssi;
    u->last_channel = last_channel;
    if (!config_candidate_commit())
        return send_err(req, 500, "could not save settings (old settings kept)");
    char buf[64];
    snprintf(buf, sizeof(buf), "{\"ok\":true,\"id\":%d}", slot);
    return send_json(req, 200, buf);
}

static esp_err_t api_settings_get(httpd_req_t *req)
{
    char ssid[128], country[16];
    esc_into(ssid, sizeof(ssid), g_cfg.ap_ssid);
    esc_into(country, sizeof(country), g_cfg.country);
    char buf[512];
    snprintf(buf, sizeof(buf),
        "{\"ap_ssid\":\"%s\",\"max_clients\":%d,\"hide_ssid\":%d,\"ht20_only\":%d,"
        "\"country\":\"%s\",\"tx_power_dbm\":%d,\"led_mode\":%d,\"sensitivity\":%d,"
        "\"language\":%d,\"ap_subnet_octet\":%d,\"portal_from_uplink\":%d,"
        "\"mode\":%d,\"refresh_clients_on_switch\":%d,\"pin\":%d}",
        ssid, g_cfg.max_clients, g_cfg.hide_ssid, g_cfg.ht20_only, country,
        g_cfg.tx_power_dbm, g_cfg.led_mode, g_cfg.sensitivity, g_cfg.language,
        g_cfg.ap_subnet_octet, g_cfg.portal_from_uplink,
        g_cfg.mode, g_cfg.refresh_clients_on_switch, g_cfg.pin_index);
    return send_json(req, 200, buf);
}


/* v1.2.0 failed-SHA memory: exact image that rolled back/crashed is
   rejected on re-upload (a newer build has a different SHA). */
static bool ota_sha_previously_failed(const char *sha_hex)
{
    char failed_sha[65], failed_ver[32];
    return faultlog_ota_failed_get(failed_sha, sizeof(failed_sha),
                                   failed_ver, sizeof(failed_ver)) &&
           strcmp(failed_sha, sha_hex) == 0;
}

static void ota_failed_msg(char *msg, size_t cap, const char *uploaded_ver)
{
    char up[48];
    esc_into(up, sizeof(up), uploaded_ver ? uploaded_ver : "?");
    snprintf(msg, cap,
             "this exact firmware failed before and was rolled back: "
             "running v%s, uploaded v%s, old firmware kept - upload a newer build / "
             "یہی فرم ویئر پہلے ناکام ہو کر واپس ہو چکا ہے، نیا بلڈ اپ لوڈ کریں",
             FW_VERSION, up);
}

static esp_err_t api_ota_upload(httpd_req_t *req)
{
    if (s_upload_busy) return send_err(req, 409, "update already uploading");
    if (g_safe_mode && !portal_setup_window_open())
        return send_err(req, 403,
            "safe mode OTA: press BOOT briefly to arm update, then retry");
    /* Busy flag BEFORE esp_ota_begin, cleared on every exit path, so the
       supervisor never probes/restarts the portal mid-upload. */
    s_upload_busy = true;
    esp_err_t result = ESP_FAIL;
    char *buf = NULL;
    esp_ota_handle_t handle = 0;
    bool begun = false;
    s_ota_pending = false;
    s_ota_partition = NULL;
    const esp_partition_t *part = esp_ota_get_next_update_partition(NULL);
    if (!part) { result = send_err(req, 500, "no OTA partition"); goto out; }
    if (req->content_len <= 0 || (size_t)req->content_len > part->size) {
        result = send_err(req, 400, "file too large or empty"); goto out;
    }
    buf = malloc(8192);
    if (!buf) { result = send_err(req, 500, "not enough memory"); goto out; }
    if (esp_ota_begin(part, req->content_len, &handle) != ESP_OK) {
        result = send_err(req, 500, "OTA begin failed"); goto out;
    }
    begun = true;
    led_set_state(6);
    {
        sha256_ctx_t sha;
        logic_sha256_init(&sha);
        int remaining = req->content_len;
        uint32_t started = now_ms();
        uint32_t last_progress_ms = now_ms();
        esp_err_t err = ESP_OK;
        while (remaining > 0) {
            /* Stall detection (no progress 15 s), NOT a rate floor:
               slow-but-moving uploads on weak WiFi must succeed. */
            if (now_ms() - last_progress_ms > 15000 ||
                now_ms() - started > 600000) {
                err = ESP_ERR_TIMEOUT;
                break;
            }
            int want = remaining > 8192 ? 8192 : remaining;
            int r = httpd_req_recv(req, buf, want);
            if (r == HTTPD_SOCK_ERR_TIMEOUT) continue; /* stall clock decides */
            if (r <= 0) { err = ESP_FAIL; break; }
            last_progress_ms = now_ms();
            logic_sha256_update(&sha, buf, r);
            err = esp_ota_write(handle, buf, r);
            if (err != ESP_OK) break;
            remaining -= r;
        }
        uint8_t digest[32];
        logic_sha256_final(&sha, digest);
        if (err != ESP_OK) {
            esp_ota_abort(handle);
            begun = false;
            faultlog_add("ota_fail", "upload stalled/interrupted, old firmware kept");
            result = send_err(req, 500, "upload failed, old firmware kept");
            goto out;
        }
        if (esp_ota_end(handle) != ESP_OK) {
            begun = false;
            faultlog_add("ota_fail", "image validation failed (wrong/truncated file?)");
            result = send_err(req, 400, "invalid firmware file, old firmware kept");
            goto out;
        }
        begun = false;
        esp_app_desc_t desc;
        bool desc_ok = esp_ota_get_partition_description(part, &desc) == ESP_OK;
        if (!desc_ok || strcmp(desc.project_name, "esp32_repeater") != 0 ||
            !logic_version_at_least(desc.version, FW_VERSION)) {
            char up[48], msg[192], fl[96];
            esc_into(up, sizeof(up), desc_ok ? desc.version : "?");
            snprintf(msg, sizeof(msg),
                     "not a newer repeater firmware: running v%s, uploaded v%s, old firmware kept",
                     FW_VERSION, up);
            snprintf(fl, sizeof(fl), "ota rejected running=%s uploaded=%s",
                     FW_VERSION, desc_ok ? desc.version : "?");
            faultlog_add("ota_fail", fl);
            result = send_err(req, 400, msg);
            goto out;
        }
        strlcpy(s_ota_version, desc.version, sizeof(s_ota_version));
        to_hex(digest, 32, s_ota_sha);
        if (ota_sha_previously_failed(s_ota_sha)) {
            char msg[384], fl[96];
            ota_failed_msg(msg, sizeof(msg), desc.version);
            snprintf(fl, sizeof(fl),
                     "ota rejected previously failed SHA v%s", desc.version);
            faultlog_add("ota_fail", fl);
            s_ota_pending = false;
            s_ota_partition = NULL;
            result = send_err(req, 400, msg);
            goto out;
        }
        s_ota_size = req->content_len;
        s_ota_partition = part;
        s_ota_pending = true;
        char ver[96];
        esc_into(ver, sizeof(ver), s_ota_version);
        char out[320];
        snprintf(out, sizeof(out),
                 "{\"ok\":true,\"new_version\":\"%s\",\"size\":%u,\"sha256\":\"%s\"}",
                 ver, (unsigned)s_ota_size, s_ota_sha);
        result = send_json(req, 200, out);
    }
out:
    if (begun) esp_ota_abort(handle);
    free(buf);
    s_upload_busy = false;
    return result;
}

static void reboot_task(void *arg)
{
    (void)arg;
    vTaskDelay(pdMS_TO_TICKS(800));
    faultlog_flush();
    esp_restart();
}

static void schedule_reboot(const char *cause)
{
    faultlog_rtc_cause_set(cause ? cause : "portal reboot");
    if (s_reboot_scheduled) return; /* single-shot */
    s_reboot_scheduled = true;
    app_clear_boot_counter(); /* intentional restart is not a failed boot */
    if (xTaskCreate(reboot_task, "reboot", 2048, NULL, 5, NULL) != pdPASS) {
        ESP_LOGE(TAG, "reboot task create failed, restarting inline");
        vTaskDelay(pdMS_TO_TICKS(800));
        faultlog_flush();
        esp_restart();
    }
}

/* Delayed AP apply: HTTP response goes out FIRST on the old AP, then the
   AP settings change (clients rejoin). Applying inline killed the
   response and looked like a hang. */
static void ap_apply_task(void *arg)
{
    (void)arg;
    vTaskDelay(pdMS_TO_TICKS(1200));
    wifi_mgr_reapply_ap_network(); /* config+IP/DHCP+NAT together (v1.1.1) */
    if (s_pending_use_now >= 0) {
        int idx = s_pending_use_now;
        s_pending_use_now = -1;
        wifi_mgr_use_now(idx);
    }
    s_ap_apply_scheduled = false;
    vTaskDelete(NULL);
}
static void schedule_ap_apply(int use_now_idx)
{
    if (use_now_idx >= 0) s_pending_use_now = use_now_idx;
    if (s_ap_apply_scheduled) return; /* single-shot */
    s_ap_apply_scheduled = true;
    if (xTaskCreate(ap_apply_task, "ap_apply", 3072, NULL, 4, NULL) != pdPASS) {
        s_ap_apply_scheduled = false;
        ESP_LOGE(TAG, "ap_apply task create failed, applying inline");
        wifi_mgr_apply_ap_settings();
    }
}

static bool parse_uplink_action(const char *uri, const char *action, int *id_out)
{
    char fmt[64];
    snprintf(fmt, sizeof(fmt), "/api/uplinks/%%d/%s%%n", action);
    int id = -1, used = 0;
    if (sscanf(uri, fmt, &id, &used) != 1 || uri[used] != 0) return false;
    if (id < 0 || id >= MAX_UPLINKS) return false;
    *id_out = id;
    return true;
}

static bool parse_uplink_delete(const char *uri, int *id_out)
{
    int id = -1, used = 0;
    if (sscanf(uri, "/api/uplinks/%d%n", &id, &used) != 1 || uri[used] != 0)
        return false;
    if (id < 0 || id >= MAX_UPLINKS) return false;
    *id_out = id;
    return true;
}

static int hex_value(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static bool parse_mac_action(const char *uri, const char *action, uint8_t mac[6])
{
    char mac_str[24] = {0};
    char fmt[64];
    snprintf(fmt, sizeof(fmt), "/api/clients/%%23[^/]/%s%%n", action);
    int used = 0;
    if (sscanf(uri, fmt, mac_str, &used) != 1 || uri[used] != 0) return false;
    if (strlen(mac_str) != 17) return false;
    for (int i = 0; i < 6; i++) {
        const char *p = mac_str + i * 3;
        int hi = hex_value(p[0]), lo = hex_value(p[1]);
        if (hi < 0 || lo < 0) return false;
        if (i < 5 && p[2] != ':') return false;
        mac[i] = (uint8_t)((hi << 4) | lo);
    }
    return true;
}

/* Proper scan status codes: 202 queued/coalesced (poll GET /api/scan),
   409 busy connecting, 429 rate limited. Never a silent 200 false. */
static esp_err_t scan_request_response(httpd_req_t *req, bool full)
{
    scan_req_t r = wifi_mgr_request_scan(full);
    switch (r) {
    case SCAN_QUEUED: {
        char buf[96];
        snprintf(buf, sizeof(buf),
                 "{\"ok\":true,\"state\":\"queued\",\"generation\":%u}",
                 (unsigned)wifi_mgr_scan_generation());
        return send_json(req, 202, buf);
    }
    case SCAN_COALESCED: {
        char buf[128];
        snprintf(buf, sizeof(buf),
                 "{\"ok\":true,\"state\":\"running\",\"coalesced\":true,\"generation\":%u}",
                 (unsigned)wifi_mgr_scan_generation());
        return send_json(req, 202, buf);
    }
    case SCAN_BUSY_CONNECTING:
        return send_err(req, 409, "busy connecting to WiFi, try scan again in a few seconds");
    case SCAN_BUSY_CLIENTS:
        return send_err(req, 409, "clients connected: scan blocked to protect internet, disconnect phones first");
    default:
        return send_err(req, 429, "scan too frequent, wait 10 seconds");
    }
}

static esp_err_t api_dispatch(httpd_req_t *req)
{
    const char *uri = req->uri;
    bool is_post = req->method == HTTP_POST;
    bool is_put = req->method == HTTP_PUT;
    bool is_del = req->method == HTTP_DELETE;

    if ((is_post || is_put || is_del) && !mutation_headers_ok(req))
        return send_err(req, 403, "bad request origin");

    /* public / setup */
    if (strcmp(uri, "/api/session") == 0) return api_session(req);
    if (strcmp(uri, "/api/login") == 0 && is_post) return api_login(req);
    /* Setup page + scan are ALWAYS open while unconfigured (no lockout);
       only setup/complete needs the armed physical-presence window. */
    if (strcmp(uri, "/api/scan") == 0 && req->method == HTTP_GET &&
        !g_cfg.configured) {
        wifi_mgr_scan_results_json(s_portal_scratch,
                                   sizeof(s_portal_scratch));
        return send_json(req, 200, s_portal_scratch);
    }
    if (!g_cfg.configured) {
        if (strcmp(uri, "/api/setup/scan") == 0 && is_post)
            return scan_request_response(req, true);
        if (strcmp(uri, "/api/setup/complete") == 0 && is_post) {
            if (!portal_setup_window_open())
                return send_err(req, 403,
                    "setup not armed: press BOOT button briefly on the board, then finish setup (your form is kept)");
            char *body = read_body(req, 4096);
            if (!body) return send_err(req, 400, "bad request");
            cJSON *j = cJSON_Parse(body);
            if (!j) { free(body); return send_err(req, 400, "bad JSON"); }
            const char *ap_ssid = jstr(j, "ap_ssid");
            const char *ap_pw = jstr(j, "ap_password");
            const char *admin = jstr(j, "admin_password");
            const char *up_ssid = jstr(j, "uplink_ssid");
            const char *up_pw = jstr(j, "uplink_password");
            esp_err_t r;
            if (!logic_valid_ssid(ap_ssid))
                r = send_err(req, 400, "repeater WiFi name must be 1-32 characters");
            else if (strlen(ap_pw) < 8 || strlen(ap_pw) > 63)
                r = send_err(req, 400, "repeater WiFi password must be 8-63 characters");
            else if (strlen(admin) < 8 || strlen(admin) > 63)
                r = send_err(req, 400, "admin password must be 8-63 characters");
            else if (logic_common_password(admin) ||
                     logic_common_password(ap_pw))
                r = send_err(req, 400, "that password is too common, choose a different one");
            else if (strcmp(admin, ap_pw) == 0)
                r = send_err(req, 400, "admin password must be different from repeater WiFi password");
            else if (up_ssid[0] && !logic_valid_ssid(up_ssid))
                r = send_err(req, 400, "uplink WiFi name must be 1-32 characters");
            else if (up_ssid[0] && !logic_valid_password(up_pw))
                r = send_err(req, 400, "uplink WiFi password must be empty (open) or 8-63 characters");
            else {
                app_config_t *cand = config_candidate_begin();
                int up_slot = -1;
                if (up_ssid[0]) {
                    for (int i = 0; i < MAX_UPLINKS; i++)
                        if (strcmp(cand->uplinks[i].ssid, up_ssid) == 0) up_slot = i;
                    if (up_slot < 0)
                        for (int i = 0; i < MAX_UPLINKS; i++)
                            if (!cand->uplinks[i].ssid[0]) { up_slot = i; break; }
                }
                if (up_ssid[0] && up_slot < 0) {
                    r = send_err(req, 409, "saved WiFi list is full (12)");
                } else if (!config_set_admin_password_on(cand, admin)) {
                    r = send_err(req, 400, "admin password must be 8-63 characters and not common");
                } else {
                    strlcpy(cand->ap_ssid, ap_ssid, sizeof(cand->ap_ssid));
                    strlcpy(cand->ap_password, ap_pw, sizeof(cand->ap_password));
                    cand->language = (uint8_t)logic_clamp_int(jint(j, "language", 0), 0, 1);
                    if (up_ssid[0]) {
                        uplink_cfg_t *u = &cand->uplinks[up_slot];
                        uint32_t ok = u->ok_count, fail = u->fail_count;
                        memset(u, 0, sizeof(*u));
                        strlcpy(u->ssid, up_ssid, sizeof(u->ssid));
                        strlcpy(u->password, up_pw, sizeof(u->password));
                        u->enabled = 1;
                        u->priority = 5;
                        u->last_rssi = -90;
                        u->ok_count = ok;
                        u->fail_count = fail;
                    }
                    cand->configured = 1;
                    if (!config_candidate_commit()) {
                        r = send_err(req, 500, "could not save setup (nothing changed, try again)");
                    } else {
                        s_setup_deadline_ms = 0;
                        memset(s_sessions, 0, sizeof(s_sessions));
                        faultlog_add("setup", "setup completed");
                        r = send_json(req, 200, "{\"ok\":true}");
                        schedule_ap_apply(up_ssid[0] ? up_slot : -1);
                    }
                }
            }
            cJSON_Delete(j);
            free(body);
            return r;
        }
        return send_err(req, 403, "setup not complete");
    }

    /* everything below needs auth; mutations need CSRF */
    session_t *sess = find_session(req);
    if (!sess) return send_err(req, 401, "login required");
    if ((is_post || is_put || is_del) && !check_csrf(req, sess))
        return send_err(req, 403, "CSRF check failed");

    if (strcmp(uri, "/api/status") == 0) return api_status(req);
    if (strcmp(uri, "/api/logout") == 0 && is_post) {
        sess->used = false;
        return send_json(req, 200, "{\"ok\":true}");
    }
    if (strcmp(uri, "/api/uplinks") == 0 && req->method == HTTP_GET)
        return api_uplinks_get(req);
    if (strcmp(uri, "/api/settings") == 0 && req->method == HTTP_GET)
        return api_settings_get(req);
    if (strcmp(uri, "/api/clients") == 0 && req->method == HTTP_GET) {
        wifi_mgr_clients_json(s_portal_scratch,
                              sizeof(s_portal_scratch));
        return send_json(req, 200, s_portal_scratch);
    }
    if (strcmp(uri, "/api/scan") == 0 && req->method == HTTP_GET) {
        wifi_mgr_scan_results_json(s_portal_scratch,
                                   sizeof(s_portal_scratch));
        return send_json(req, 200, s_portal_scratch);
    }
    if (strcmp(uri, "/api/diag") == 0 && req->method == HTTP_GET)
        return api_diag(req);
    if (strcmp(uri, "/api/logs") == 0 && req->method == HTTP_GET) {
        faultlog_json(s_portal_scratch, sizeof(s_portal_scratch));
        return send_json(req, 200, s_portal_scratch);
    }
    if (strcmp(uri, "/api/logs") == 0 && is_del) {
        faultlog_clear();
        return send_json(req, 200, "{\"ok\":true}");
    }
    if (strcmp(uri, "/api/tests/antenna") == 0 && req->method == HTTP_GET) {
        char buf[640];
        wifi_mgr_antenna_json(buf, sizeof(buf));
        return send_json(req, 200, buf);
    }
    if (strcmp(uri, "/api/blocked") == 0 && req->method == HTTP_GET) {
        char *buf = s_portal_scratch;
        size_t o = 0;
        o += (size_t)snprintf(buf + o, sizeof(s_portal_scratch) - o, "[");
        bool first = true;
        static const uint8_t zero6[6] = {0};
        for (int i = 0; i < MAX_DENYLIST; i++) {
            if (memcmp(g_cfg.denylist[i], zero6, 6) == 0) continue;
            o += (size_t)snprintf(buf + o, sizeof(s_portal_scratch) - o,
                "%s{\"mac\":\"%02x:%02x:%02x:%02x:%02x:%02x\"}",
                first ? "" : ",",
                g_cfg.denylist[i][0], g_cfg.denylist[i][1],
                g_cfg.denylist[i][2], g_cfg.denylist[i][3],
                g_cfg.denylist[i][4], g_cfg.denylist[i][5]);
            first = false;
        }
        o += (size_t)snprintf(buf + o, sizeof(s_portal_scratch) - o, "]");
        return send_json(req, 200, buf);
    }
    if (strcmp(uri, "/api/ota/upload") == 0 && is_post) return api_ota_upload(req);
    if (strcmp(uri, "/api/ota/confirm-reboot") == 0 && is_post) {
        if (!s_ota_pending || !s_ota_partition)
            return send_err(req, 409, "no update uploaded");
        if (g_safe_mode && !portal_setup_window_open())
            return send_err(req, 403, "safe mode OTA: press BOOT briefly to arm update");
        char *body = read_body(req, 1024);
        cJSON *j = body ? cJSON_Parse(body) : NULL;
        bool sha_ok = j && strcmp(jstr(j, "sha256"), s_ota_sha) == 0;
        bool reauth = j && reauth_ok(req, jstr(j, "current_password"));
        if (j) cJSON_Delete(j);
        free(body);
        if (!sha_ok)
            return send_err(req, 409, "update checksum mismatch, upload again");
        if (!reauth) return send_err(req, 401, "current admin password required");
        esp_app_desc_t desc;
        if (esp_ota_get_partition_description(s_ota_partition, &desc) != ESP_OK ||
            strcmp(desc.project_name, "esp32_repeater") != 0 ||
            strcmp(desc.version, s_ota_version) != 0)
            return send_err(req, 409, "uploaded update changed, upload again");
        if (ota_sha_previously_failed(s_ota_sha)) {
            char msg[384];
            ota_failed_msg(msg, sizeof(msg), s_ota_version);
            faultlog_add("ota_fail", "confirm rejected previously failed SHA");
            return send_err(req, 409, msg);
        }
        /* Persist pending record BEFORE switching boot partition, so a
           crash/rollback of the new image can be attributed to this
           exact SHA on the next boot. Failure to persist does not
           block the update (old behaviour), it is only logged. */
        if (!faultlog_ota_pending_set(s_ota_sha, s_ota_version,
                                      s_ota_partition->label))
            faultlog_add("ota", "pending SHA record could not be saved");
        if (esp_ota_set_boot_partition(s_ota_partition) != ESP_OK) {
            faultlog_ota_pending_clear();
            return send_err(req, 500, "could not set boot partition");
        }
        s_ota_pending = false;
        faultlog_add("ota", "update confirmed, rebooting");
        send_json(req, 200, "{\"ok\":true}");
        schedule_reboot("OTA update");
        return ESP_OK;
    }

    /* JSON-body mutations */
    char *body = NULL;
    cJSON *j = NULL;
    if (is_post || is_put) {
        body = read_body(req, 16384);
        if (body) j = cJSON_Parse(body);
    }
    /* v1.1.0 P0: NO eager 404 here. The old code sent 404 immediately,
       then a second response from the matched handler (double response,
       corrupted JSON). 404 is sent once, at the end, if unhandled. */
    esp_err_t r = ESP_ERR_NOT_FOUND;
    int id = -1;
    uint8_t mac[6] = {0};
    bool needs_json =
        (strcmp(uri, "/api/uplinks") == 0 && is_post) ||
        (strcmp(uri, "/api/settings/ap") == 0 && is_put) ||
        (strcmp(uri, "/api/settings/portal") == 0 && is_put) ||
        (strcmp(uri, "/api/password") == 0 && is_post) ||
        (strcmp(uri, "/api/config/import") == 0 && is_post) ||
        (strcmp(uri, "/api/factory-reset") == 0 && is_post) ||
        parse_uplink_action(uri, "enable", &id);
    if (needs_json && !j) {
        free(body);
        return send_err(req, 400, "bad JSON");
    }

    if (strcmp(uri, "/api/scan") == 0 && is_post) {
        r = scan_request_response(req, j ? jint(j, "full", 1) : 1);
    } else if (strcmp(uri, "/api/uplinks") == 0 && is_post && j) {
        r = api_uplink_add(req, j);
    } else if (parse_uplink_action(uri, "use", &id) && is_post) {
        r = wifi_mgr_use_now(id) ? send_json(req, 200, "{\"ok\":true}")
                                 : send_err(req, 400, "unknown or disabled uplink");
    } else if (parse_uplink_action(uri, "pin", &id) && is_post) {
        r = wifi_mgr_set_pin(id) ? send_json(req, 200, "{\"ok\":true}")
                                 : send_err(req, 400, "unknown or disabled uplink");
    } else if (parse_uplink_action(uri, "enable", &id) && is_post && j) {
        r = wifi_mgr_set_uplink_enabled(id, jint(j, "enabled", 1) != 0)
            ? send_json(req, 200, "{\"ok\":true}")
            : send_err(req, 400, "unknown uplink or save failed");
    } else if (strcmp(uri, "/api/uplinks/auto") == 0 && is_post) {
        r = wifi_mgr_set_pin(-1) ? send_json(req, 200, "{\"ok\":true}")
                                 : send_err(req, 500, "could not save settings");
    } else if (parse_uplink_delete(uri, &id) && is_del) {
        r = wifi_mgr_forget_uplink(id) ? send_json(req, 200, "{\"ok\":true}")
                                       : send_err(req, 400, "unknown uplink or save failed");
    } else if (strcmp(uri, "/api/settings/ap") == 0 && is_put && j) {
        const char *ssid = jstr(j, "ap_ssid");
        const char *pw = jstr(j, "ap_password");
        if (!logic_valid_ssid(ssid)) r = send_err(req, 400, "WiFi name must be 1-32 characters");
        else if (pw[0] && (strlen(pw) < 8 || strlen(pw) > 63))
            r = send_err(req, 400, "WiFi password must be 8-63 characters");
        else if (pw[0] && logic_common_password(pw))
            r = send_err(req, 400, "that WiFi password is too common");
        else if (pw[0] && config_check_admin_password(pw))
            r = send_err(req, 400, "WiFi password must be different from admin password");
        else {
            const char *cc_in = jstr(j, "country");
            char cc[3] = {0};
            if (strlen(cc_in) == 2) {
                cc[0] = cc_in[0] >= 'a' && cc_in[0] <= 'z' ? cc_in[0] - 32 : cc_in[0];
                cc[1] = cc_in[1] >= 'a' && cc_in[1] <= 'z' ? cc_in[1] - 32 : cc_in[1];
            }
            if (!logic_country_supported(cc)) {
                r = send_err(req, 400, "country code not supported (use 01 or a supported 2-letter code)");
            } else {
                app_config_t *cand = config_candidate_begin();
                strlcpy(cand->ap_ssid, ssid, sizeof(cand->ap_ssid));
                if (pw[0]) strlcpy(cand->ap_password, pw, sizeof(cand->ap_password));
                cand->max_clients = (uint8_t)logic_clamp_int(jint(j, "max_clients", 8), 1, 8);
                cand->hide_ssid = jint(j, "hide_ssid", 0) ? 1 : 0;
                cand->ht20_only = jint(j, "ht20_only", 1) ? 1 : 0;
                strlcpy(cand->country, cc, sizeof(cand->country));
                int tx = jint(j, "tx_power_dbm", 0);
                cand->tx_power_dbm = tx == 0 ? 0
                    : (int8_t)logic_clamp_int(tx, 2, 20);
                if (!config_candidate_commit())
                    r = send_err(req, 500, "could not save settings (old settings kept)");
                else {
                    r = send_json(req, 200, "{\"ok\":true}");
                    schedule_ap_apply(-1); /* response first, then AP change */
                }
            }
        }
    } else if (strcmp(uri, "/api/settings/portal") == 0 && is_put && j) {
        app_config_t *cand = config_candidate_begin();
        if (cJSON_GetObjectItem(j, "sensitivity"))
            cand->sensitivity = (uint8_t)logic_clamp_int(jint(j, "sensitivity", 1), 0, 2);
        if (cJSON_GetObjectItem(j, "led_mode"))
            cand->led_mode = (uint8_t)logic_clamp_int(jint(j, "led_mode", 0), 0, 2);
        if (cJSON_GetObjectItem(j, "language"))
            cand->language = (uint8_t)logic_clamp_int(jint(j, "language", 0), 0, 1);
        if (cJSON_GetObjectItem(j, "mode"))
            cand->mode = (uint8_t)logic_clamp_int(jint(j, "mode", 0), 0, 1);
        if (cJSON_GetObjectItem(j, "refresh_clients_on_switch"))
            cand->refresh_clients_on_switch =
                jint(j, "refresh_clients_on_switch", 0) ? 1 : 0;
        if (cJSON_GetObjectItem(j, "portal_from_uplink"))
            cand->portal_from_uplink =
                jint(j, "portal_from_uplink", 0) ? 1 : 0;
        r = config_candidate_commit() ? send_json(req, 200, "{\"ok\":true}")
                          : send_err(req, 500, "could not save settings (old settings kept)");
    } else if (parse_mac_action(uri, "kick", mac) && is_post) {
        wifi_mgr_kick_client(mac);
        r = send_json(req, 200, "{\"ok\":true}");
    } else if (parse_mac_action(uri, "block", mac) && is_post) {
        uint8_t own_ap[6], own_sta[6];
        esp_read_mac(own_ap, ESP_MAC_WIFI_SOFTAP);
        esp_read_mac(own_sta, ESP_MAC_WIFI_STA);
        if (!logic_mac_usable(mac) ||
            memcmp(mac, own_ap, 6) == 0 || memcmp(mac, own_sta, 6) == 0) {
            r = send_err(req, 400, "cannot block this device / that MAC");
        } else {
            static const uint8_t zero[6] = {0};
            bool exists = false, added = false;
            app_config_t *cand = config_candidate_begin();
            for (int i = 0; i < MAX_DENYLIST; i++)
                if (memcmp(cand->denylist[i], mac, 6) == 0) exists = true;
            if (!exists) {
                for (int i = 0; i < MAX_DENYLIST; i++)
                    if (memcmp(cand->denylist[i], zero, 6) == 0) {
                        memcpy(cand->denylist[i], mac, 6);
                        added = true;
                        break;
                    }
            }
            if (!exists && !added) r = send_err(req, 409, "blocked list is full (8)");
            else if (!config_candidate_commit())
                r = send_err(req, 500, "could not save settings (old settings kept)");
            else {
                wifi_mgr_kick_client(mac);
                r = send_json(req, 200, "{\"ok\":true}");
            }
        }
    } else if (parse_mac_action(uri, "unblock", mac) && is_post) {
        app_config_t *cand = config_candidate_begin();
        bool removed = false;
        for (int i = 0; i < MAX_DENYLIST; i++)
            if (memcmp(cand->denylist[i], mac, 6) == 0) {
                memset(cand->denylist[i], 0, 6);
                removed = true;
            }
        if (!removed) r = send_err(req, 404, "that device is not blocked");
        else if (!config_candidate_commit())
            r = send_err(req, 500, "could not save settings (old settings kept)");
        else r = send_json(req, 200, "{\"ok\":true}");
    } else if (strcmp(uri, "/api/tests/antenna/start") == 0 && is_post) {
        r = wifi_mgr_antenna_test_start()
            ? send_json(req, 202, "{\"ok\":true}")
            : send_err(req, 409, "antenna test already running");
    } else if (strcmp(uri, "/api/password") == 0 && is_post && j) {
        const char *new_pw = jstr(j, "new_password");
        if (!reauth_ok(req, jstr(j, "current_password")))
            r = send_err(req, 401, "current admin password required");
        else if (strcmp(new_pw, g_cfg.ap_password) == 0)
            r = send_err(req, 400, "admin password must be different from WiFi password");
        else {
            app_config_t *cand = config_candidate_begin();
            if (!config_set_admin_password_on(cand, new_pw))
                r = send_err(req, 400, "admin password must be 8-63 characters and not common");
            else if (!config_candidate_commit())
                r = send_err(req, 500, "could not save settings (old password kept)");
            else {
                for (int i = 0; i < MAX_SESSIONS; i++)
                    if (&s_sessions[i] != sess) s_sessions[i].used = false;
                r = send_json(req, 200, "{\"ok\":true}");
            }
        }
    } else if (strcmp(uri, "/api/config/export") == 0 && is_post) {
        cJSON *root = cJSON_CreateObject();
        cJSON_AddStringToObject(root, "format", "esp32-repeater-config-v1");
        cJSON_AddStringToObject(root, "ap_ssid", g_cfg.ap_ssid);
        cJSON_AddNumberToObject(root, "sensitivity", g_cfg.sensitivity);
        cJSON_AddNumberToObject(root, "mode", g_cfg.mode);
        cJSON_AddNumberToObject(root, "led_mode", g_cfg.led_mode);
        cJSON_AddNumberToObject(root, "language", g_cfg.language);
        cJSON_AddNumberToObject(root, "max_clients", g_cfg.max_clients);
        cJSON_AddNumberToObject(root, "hide_ssid", g_cfg.hide_ssid);
        cJSON_AddNumberToObject(root, "ht20_only", g_cfg.ht20_only);
        cJSON_AddNumberToObject(root, "tx_power_dbm", g_cfg.tx_power_dbm);
        cJSON_AddNumberToObject(root, "ap_subnet_octet", g_cfg.ap_subnet_octet);
        cJSON_AddNumberToObject(root, "portal_from_uplink", g_cfg.portal_from_uplink);
        cJSON_AddNumberToObject(root, "refresh_clients_on_switch",
                                g_cfg.refresh_clients_on_switch);
        cJSON_AddNumberToObject(root, "pin_index", g_cfg.pin_index);
        cJSON_AddStringToObject(root, "country", g_cfg.country);
        cJSON *arr = cJSON_AddArrayToObject(root, "uplinks");
        int uplink_count = 0;
        for (int i = 0; i < MAX_UPLINKS; i++) {
            if (!g_cfg.uplinks[i].ssid[0]) continue;
            uplink_count++;
            cJSON *u = cJSON_CreateObject();
            cJSON_AddStringToObject(u, "ssid", g_cfg.uplinks[i].ssid);
            cJSON_AddNumberToObject(u, "priority", g_cfg.uplinks[i].priority);
            cJSON_AddNumberToObject(u, "metered", g_cfg.uplinks[i].metered);
            cJSON_AddNumberToObject(u, "hidden", g_cfg.uplinks[i].hidden);
            cJSON_AddNumberToObject(u, "enabled", g_cfg.uplinks[i].enabled);
            cJSON_AddItemToArray(arr, u);
        }
        cJSON_AddNumberToObject(root, "uplink_count", uplink_count);
        cJSON *res = cJSON_AddArrayToObject(root, "reservations");
        int res_count = 0;
        for (int i = 0; i < MAX_RESERVATIONS; i++) {
            if (!logic_mac_usable(g_cfg.reservations[i].mac)) continue;
            res_count++;
            char mac_s[18];
            snprintf(mac_s, sizeof(mac_s), "%02x:%02x:%02x:%02x:%02x:%02x",
                     g_cfg.reservations[i].mac[0], g_cfg.reservations[i].mac[1],
                     g_cfg.reservations[i].mac[2], g_cfg.reservations[i].mac[3],
                     g_cfg.reservations[i].mac[4], g_cfg.reservations[i].mac[5]);
            cJSON *u = cJSON_CreateObject();
            cJSON_AddStringToObject(u, "mac", mac_s);
            cJSON_AddNumberToObject(u, "last_octet",
                                    g_cfg.reservations[i].last_octet);
            cJSON_AddStringToObject(u, "name", g_cfg.reservations[i].name);
            cJSON_AddItemToArray(res, u);
        }
        cJSON_AddNumberToObject(root, "reservation_count", res_count);
        cJSON *deny = cJSON_AddArrayToObject(root, "denylist");
        int deny_count = 0;
        for (int i = 0; i < MAX_DENYLIST; i++) {
            if (!logic_mac_usable(g_cfg.denylist[i])) continue;
            deny_count++;
            char mac_s[18];
            snprintf(mac_s, sizeof(mac_s), "%02x:%02x:%02x:%02x:%02x:%02x",
                     g_cfg.denylist[i][0], g_cfg.denylist[i][1],
                     g_cfg.denylist[i][2], g_cfg.denylist[i][3],
                     g_cfg.denylist[i][4], g_cfg.denylist[i][5]);
            cJSON_AddItemToArray(deny, cJSON_CreateString(mac_s));
        }
        cJSON_AddNumberToObject(root, "denylist_count", deny_count);
        char *out = cJSON_PrintUnformatted(root);
        r = send_json(req, 200, out ? out : "{}");
        free(out);
        cJSON_Delete(root);
    } else if (strcmp(uri, "/api/config/import") == 0 && is_post && j) {
        if (strcmp(jstr(j, "format"), "esp32-repeater-config-v1") != 0) {
            r = send_err(req, 400, "not a repeater config file");
        } else {
            app_config_t *cand = config_candidate_begin();
            const char *ssid = jstr(j, "ap_ssid");
            if (logic_valid_ssid(ssid))
                strlcpy(cand->ap_ssid, ssid, sizeof(cand->ap_ssid));
            cand->sensitivity = (uint8_t)logic_clamp_int(jint(j, "sensitivity", cand->sensitivity), 0, 2);
            cand->mode = (uint8_t)logic_clamp_int(jint(j, "mode", cand->mode), 0, 1);
            cand->led_mode = (uint8_t)logic_clamp_int(jint(j, "led_mode", cand->led_mode), 0, 2);
            cand->language = (uint8_t)logic_clamp_int(jint(j, "language", cand->language), 0, 1);
            cand->max_clients = (uint8_t)logic_clamp_int(jint(j, "max_clients", cand->max_clients), 1, 8);
            if (cJSON_GetObjectItem(j, "hide_ssid"))
                cand->hide_ssid = jint(j, "hide_ssid", 0) ? 1 : 0;
            if (cJSON_GetObjectItem(j, "ht20_only"))
                cand->ht20_only = jint(j, "ht20_only", 1) ? 1 : 0;
            if (cJSON_GetObjectItem(j, "tx_power_dbm")) {
                int tx = jint(j, "tx_power_dbm", 0);
                cand->tx_power_dbm = tx == 0 ? 0
                    : (int8_t)logic_clamp_int(tx, 2, 20);
            }
            if (cJSON_GetObjectItem(j, "portal_from_uplink"))
                cand->portal_from_uplink = jint(j, "portal_from_uplink", 0) ? 1 : 0;
            if (cJSON_GetObjectItem(j, "refresh_clients_on_switch"))
                cand->refresh_clients_on_switch =
                    jint(j, "refresh_clients_on_switch", 0) ? 1 : 0;
            const char *cc = jstr(j, "country");
            if (cc[0] && logic_country_supported(cc))
                strlcpy(cand->country, cc, sizeof(cand->country));
            int imported = 0, skipped = 0;
            cJSON *arr = cJSON_GetObjectItem(j, "uplinks");
            if (cJSON_IsArray(arr)) {
                cJSON *u;
                cJSON_ArrayForEach(u, arr) {
                    const char *us = jstr(u, "ssid");
                    if (!logic_valid_ssid(us)) { skipped++; continue; }
                    bool exists = false;
                    for (int i = 0; i < MAX_UPLINKS; i++)
                        if (strcmp(cand->uplinks[i].ssid, us) == 0) exists = true;
                    int slot = -1;
                    if (!exists)
                        for (int i = 0; i < MAX_UPLINKS; i++)
                            if (!cand->uplinks[i].ssid[0]) { slot = i; break; }
                    if (slot < 0) { skipped++; continue; }
                    memset(&cand->uplinks[slot], 0, sizeof(uplink_cfg_t));
                    strlcpy(cand->uplinks[slot].ssid, us,
                            sizeof(cand->uplinks[slot].ssid));
                    /* Imported SSIDs have no password: disabled until
                       user re-adds password, never auto-join open twin. */
                    cand->uplinks[slot].enabled = 0;
                    cand->uplinks[slot].priority =
                        (uint8_t)logic_clamp_int(jint(u, "priority", 5), 0, 10);
                    cand->uplinks[slot].metered = jint(u, "metered", 0) ? 1 : 0;
                    cand->uplinks[slot].hidden = jint(u, "hidden", 0) ? 1 : 0;
                    cand->uplinks[slot].last_rssi = -90;
                    imported++;
                }
            }
            /* reservations + denylist: full-field import, MAC validated */
            cJSON *res = cJSON_GetObjectItem(j, "reservations");
            if (cJSON_IsArray(res)) {
                cJSON *u;
                cJSON_ArrayForEach(u, res) {
                    uint8_t mac_b[6];
                    char fake_uri[64];
                    snprintf(fake_uri, sizeof(fake_uri),
                             "/api/clients/%s/block", jstr(u, "mac"));
                    if (!parse_mac_action(fake_uri, "block", mac_b) ||
                        !logic_mac_usable(mac_b)) { skipped++; continue; }
                    int slot = -1;
                    for (int i = 0; i < MAX_RESERVATIONS; i++)
                        if (!logic_mac_usable(cand->reservations[i].mac)) {
                            slot = i; break;
                        }
                    if (slot < 0) { skipped++; continue; }
                    memcpy(cand->reservations[slot].mac, mac_b, 6);
                    cand->reservations[slot].last_octet =
                        (uint8_t)logic_clamp_int(jint(u, "last_octet", 0), 0, 255);
                    strlcpy(cand->reservations[slot].name, jstr(u, "name"),
                            sizeof(cand->reservations[slot].name));
                    imported++;
                }
            }
            cJSON *deny = cJSON_GetObjectItem(j, "denylist");
            if (cJSON_IsArray(deny)) {
                cJSON *u;
                cJSON_ArrayForEach(u, deny) {
                    if (!cJSON_IsString(u)) { skipped++; continue; }
                    uint8_t mac_b[6];
                    char fake_uri[64];
                    snprintf(fake_uri, sizeof(fake_uri),
                             "/api/clients/%s/block", u->valuestring);
                    if (!parse_mac_action(fake_uri, "block", mac_b) ||
                        !logic_mac_usable(mac_b)) { skipped++; continue; }
                    bool exists = false;
                    int slot = -1;
                    static const uint8_t zero6[6] = {0};
                    for (int i = 0; i < MAX_DENYLIST; i++) {
                        if (memcmp(cand->denylist[i], mac_b, 6) == 0)
                            exists = true;
                        if (slot < 0 &&
                            memcmp(cand->denylist[i], zero6, 6) == 0)
                            slot = i;
                    }
                    if (exists || slot < 0) { skipped++; continue; }
                    memcpy(cand->denylist[slot], mac_b, 6);
                    imported++;
                }
            }
            if (!config_candidate_commit()) {
                r = send_err(req, 500, "could not save settings (old settings kept)");
            } else {
                faultlog_add("config_import", "settings imported (passwords not included)");
                char out[128];
                snprintf(out, sizeof(out),
                         "{\"ok\":true,\"imported\":%d,\"skipped\":%d}",
                         imported, skipped);
                r = send_json(req, 200, out);
                schedule_ap_apply(-1);
            }
        }
    } else if (strcmp(uri, "/api/system/safe-mode/exit") == 0 && is_post) {
        g_safe_mode = false;
        app_clear_boot_counter(); /* safe-mode exit resets boot counter */
        faultlog_add("safe_mode", "exited from portal");
        r = send_json(req, 200, "{\"ok\":true}");
        schedule_reboot("safe-mode exit");
    } else if (strcmp(uri, "/api/system/restart") == 0 && is_post) {
        faultlog_add("restart", "user requested restart");
        r = send_json(req, 200, "{\"ok\":true}");
        schedule_reboot("user restart");
    } else if (strcmp(uri, "/api/factory-reset") == 0 && is_post && j) {
        if (strcmp(jstr(j, "confirm"), "RESET") != 0) {
            r = send_err(req, 400, "type RESET to confirm");
        } else if (!reauth_ok(req, jstr(j, "current_password"))) {
            r = send_err(req, 401, "current admin password required");
        } else {
            bool erase_all = cJSON_IsTrue(cJSON_GetObjectItem(j, "erase_all"));
            bool erased = config_factory_erase(!erase_all);
            if (!erased) {
                r = send_err(req, 500, "factory erase could not be verified");
            } else {
                if (erase_all) faultlog_suppress_persist(); /* no resurrect */
                else faultlog_add("factory_reset", "passwords only");
                memset(s_sessions, 0, sizeof(s_sessions));
                r = send_json(req, 200, "{\"ok\":true,\"erased\":true}");
                schedule_reboot("factory reset");
            }
        }
    }
    if (r == ESP_ERR_NOT_FOUND) r = send_err(req, 404, "not found");
    if (j) cJSON_Delete(j);
    free(body);
    return r;
}

static esp_err_t h_captive(httpd_req_t *req)
{
    uint32_t ap = netif_ip_host(wifi_mgr_ap_netif());
    if (!ap) ap = logic_ap_ip_host_order(g_cfg.ap_subnet_octet);
    char loc[48], ap_s[16];
    ip4_str(ap, ap_s, sizeof(ap_s));
    snprintf(loc, sizeof(loc), "http://%s/", ap_s);
    ESP_LOGI(TAG, "captive probe %s -> %s", req->uri, loc);
    httpd_resp_set_status(req, "302 Found");
    httpd_resp_set_hdr(req, "Location", loc);
    return httpd_resp_send(req, NULL, 0);
}

void portal_start(void)
{
    httpd_config_t cfg = HTTPD_DEFAULT_CONFIG();
    cfg.max_open_sockets = 6;
    /* v1.1.0 P0 ROOT CAUSE: default max_uri_handlers is 8, we register
       13 (4 API + root + health + 7 captive). The API handlers were
       registered last and silently failed -> every API request 404'd and
       setup/scan never worked. 20 slots (margin 7), API first, every
       registration checked and logged. v1.3.0 GET /api/diag lives
       inside the api wildcard dispatch, so it adds NO httpd
       handler: still 13 registered of 20. Any future top-level route
       must recount against this cap before registering. */
    cfg.max_uri_handlers = 20;
    cfg.lru_purge_enable = true;
    cfg.recv_wait_timeout = 5;
    cfg.send_wait_timeout = 5;
    cfg.stack_size = 16384; /* v1.4.1: dispatch+diag frames alone were ~6.8 KB */
    cfg.task_priority = 4; /* below lwIP/forwarding */
    /* Core 1: opposite the WiFi driver task (sdkconfig
       CONFIG_ESP_WIFI_TASK_PINNED_TO_CORE_0=y; main task also CPU0,
       lwIP tcpip unpinned). No clock change: 240 MHz stays. */
    cfg.core_id = 1;
    cfg.uri_match_fn = httpd_uri_match_wildcard;
    if (httpd_start(&s_server, &cfg) != ESP_OK) {
        ESP_LOGE(TAG, "httpd start failed");
        s_api_registered = false;
        return;
    }
    s_handlers_registered = 0;
    s_api_registered = false;
    /* API FIRST: if anything ever runs out of slots again, it must not
       be the API. */
    const httpd_method_t methods[] = { HTTP_GET, HTTP_POST, HTTP_PUT, HTTP_DELETE };
    int api_ok = 0;
    for (int i = 0; i < 4; i++) {
        httpd_uri_t api = { .uri = "/api/*", .method = methods[i], .handler = api_dispatch };
        esp_err_t e = httpd_register_uri_handler(s_server, &api);
        ESP_LOGI(TAG, "register /api/* method=%d -> %s", (int)methods[i],
                 esp_err_to_name(e));
        if (e == ESP_OK) { api_ok++; s_handlers_registered++; }
        else ESP_LOGE(TAG, "API handler registration FAILED method=%d: %s",
                      (int)methods[i], esp_err_to_name(e));
    }
    s_api_registered = api_ok == 4;
    httpd_uri_t root = { .uri = "/", .method = HTTP_GET, .handler = h_root };
    httpd_uri_t health = { .uri = "/health", .method = HTTP_GET, .handler = h_health };
    esp_err_t e1 = httpd_register_uri_handler(s_server, &root);
    ESP_LOGI(TAG, "register / -> %s", esp_err_to_name(e1));
    if (e1 == ESP_OK) s_handlers_registered++;
    esp_err_t e2 = httpd_register_uri_handler(s_server, &health);
    ESP_LOGI(TAG, "register /health -> %s", esp_err_to_name(e2));
    if (e2 == ESP_OK) s_handlers_registered++;
    const char *captive_paths[] = { "/generate_204", "/gen_204",
        "/hotspot-detect.html", "/connecttest.txt", "/ncsi.txt",
        "/redirect", "/favicon.ico" };
    for (size_t i = 0; i < sizeof(captive_paths) / sizeof(captive_paths[0]); i++) {
        httpd_uri_t cap = { .uri = captive_paths[i], .method = HTTP_GET,
                            .handler = h_captive };
        esp_err_t e = httpd_register_uri_handler(s_server, &cap);
        ESP_LOGI(TAG, "register %s -> %s", captive_paths[i], esp_err_to_name(e));
        if (e == ESP_OK) s_handlers_registered++;
        else ESP_LOGE(TAG, "captive handler %s FAILED: %s",
                      captive_paths[i], esp_err_to_name(e));
    }
    ESP_LOGI(TAG, "handlers registered=%d/13 api_ok=%d max_uri_handlers=%d",
             s_handlers_registered, s_api_registered, cfg.max_uri_handlers);
    if (!s_api_registered)
        faultlog_add("portal", "API handler registration FAILED");
    else if (s_handlers_registered != 13)
        /* root/health/captive shortfall was log-only; persist it so
           /api/diag shows why a route is missing after reboot. */
        faultlog_add("portal", "some non-API handlers failed to register");
    s_last_ok_ms = now_ms();
    if (!g_cfg.configured && !s_setup_deadline_ms) portal_arm_setup_30min();
    {
        uint32_t ap = logic_ap_ip_host_order(g_cfg.ap_subnet_octet);
        uint32_t actual = netif_ip_host(wifi_mgr_ap_netif());
        char cfg_s[16], act_s[16];
        ip4_str(ap, cfg_s, sizeof(cfg_s));
        ip4_str(actual, act_s, sizeof(act_s));
        ESP_LOGI(TAG, "portal up v%s configured=%d config_ap=%s actual_ap=%s api_ok=%d",
                 FW_VERSION, g_cfg.configured, cfg_s, act_s, s_api_registered);
    }
}

void portal_restart(void)
{
    if (s_server) {
        httpd_stop(s_server);
        s_server = NULL;
    }
    vTaskDelay(pdMS_TO_TICKS(300));
    portal_start();
    faultlog_add("portal_restart", "supervisor restarted portal");
}
