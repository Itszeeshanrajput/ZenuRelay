/* Fault/switch evidence ring, persisted in NVS (rate-limited).
 * Survives reboot so "why did it stop" always has an answer. Fresh code. */
#include "app.h"
#include "esp_attr.h"
#include "esp_log.h"
#include "esp_system.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"
#include "nvs.h"
#include <stdio.h>
#include <stdlib.h>

#define LOG_ENTRIES 48
typedef struct {
    uint32_t seq;
    uint32_t uptime_s;
    char code[20];
    char detail[80];
} log_entry_t;

static log_entry_t s_log[LOG_ENTRIES];
static int s_head;       /* next write index */
static int s_count;
static uint32_t s_seq;
static uint32_t s_last_write_ms;
static SemaphoreHandle_t s_mutex;
static bool s_suppress_persist; /* after factory erase until reboot */

static void lock_log(void)
{
    if (!s_mutex) s_mutex = xSemaphoreCreateMutex();
    if (s_mutex) xSemaphoreTake(s_mutex, portMAX_DELAY);
}

static void unlock_log(void)
{
    if (s_mutex) xSemaphoreGive(s_mutex);
}

static void persist_locked(void)
{
    if (s_suppress_persist) return;
    nvs_handle_t h;
    if (nvs_open("repeater", NVS_READWRITE, &h) != ESP_OK) return;
    nvs_set_blob(h, "faultlog", s_log, sizeof(s_log));
    nvs_set_i32(h, "fl_head", s_head);
    nvs_set_i32(h, "fl_count", s_count);
    nvs_set_u32(h, "fl_seq", s_seq);
    nvs_commit(h);
    nvs_close(h);
}

void faultlog_init(void)
{
    lock_log();
    s_head = 0;
    s_count = 0;
    s_seq = 0;
    memset(s_log, 0, sizeof(s_log));
    nvs_handle_t h;
    if (nvs_open("repeater", NVS_READONLY, &h) == ESP_OK) {
        size_t len = sizeof(s_log);
        if (nvs_get_blob(h, "faultlog", s_log, &len) == ESP_OK &&
            len == sizeof(s_log)) {
            int32_t v;
            if (nvs_get_i32(h, "fl_head", &v) == ESP_OK &&
                v >= 0 && v < LOG_ENTRIES)
                s_head = v;
            if (nvs_get_i32(h, "fl_count", &v) == ESP_OK)
                s_count = logic_clamp_int(v, 0, LOG_ENTRIES);
            nvs_get_u32(h, "fl_seq", &s_seq);
            for (int i = 0; i < LOG_ENTRIES; i++) {
                s_log[i].code[sizeof(s_log[i].code) - 1] = 0;
                s_log[i].detail[sizeof(s_log[i].detail) - 1] = 0;
            }
        } else {
            memset(s_log, 0, sizeof(s_log));
            s_head = 0;
            s_count = 0;
            s_seq = 0;
        }
        nvs_close(h);
    }
    unlock_log();
}

void faultlog_add(const char *code, const char *detail)
{
    const char *c = code ? code : "?";
    const char *d = detail ? detail : "";
    uint32_t uptime_s = (uint32_t)(esp_timer_get_time() / 1000000);
    lock_log();
    /* De-duplicate identical consecutive evidence for 60 s: a fault storm
       must not churn the ring or NVS. */
    if (s_count > 0) {
        int last = (s_head - 1 + LOG_ENTRIES) % LOG_ENTRIES;
        if (strcmp(s_log[last].code, c) == 0 &&
            strncmp(s_log[last].detail, d, sizeof(s_log[last].detail) - 1) == 0 &&
            uptime_s >= s_log[last].uptime_s &&
            uptime_s - s_log[last].uptime_s < 60) {
            s_log[last].uptime_s = uptime_s;
            unlock_log();
            return;
        }
    }
    log_entry_t *e = &s_log[s_head];
    e->seq = ++s_seq;
    e->uptime_s = uptime_s;
    snprintf(e->code, sizeof(e->code), "%s", c);
    snprintf(e->detail, sizeof(e->detail), "%s", d);
    s_head = (s_head + 1) % LOG_ENTRIES;
    if (s_count < LOG_ENTRIES) s_count++;
    ESP_LOGW("fault", "%s %s", e->code, e->detail);
    uint32_t now = now_ms();
    /* First entry always persists (evidence must survive an immediate
       crash); afterwards rate-limit flash wear to 5 s. */
    if (s_count == 1 || s_seq == 1 || now - s_last_write_ms > 5000) {
        s_last_write_ms = now;
        persist_locked();
    }
    unlock_log();
}

int faultlog_count(void)
{
    lock_log();
    int n = s_count;
    unlock_log();
    return n;
}

static void json_escape(char *dst, size_t cap, const char *src)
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

int faultlog_json(char *buf, size_t cap)
{
    if (!buf || cap < 3) return 0;
    lock_log();
    size_t o = 0;
    o += (size_t)snprintf(buf + o, cap - o, "[");
    for (int i = 0; i < s_count; i++) {
        int idx = (s_head - s_count + i + LOG_ENTRIES * 2) % LOG_ENTRIES;
        char code[64], detail[160];
        json_escape(code, sizeof(code), s_log[idx].code);
        json_escape(detail, sizeof(detail), s_log[idx].detail);
        int n = snprintf(NULL, 0,
            "%s{\"seq\":%u,\"uptime_s\":%u,\"code\":\"%s\",\"detail\":\"%s\"}",
            i ? "," : "", (unsigned)s_log[idx].seq,
            (unsigned)s_log[idx].uptime_s, code, detail);
        if (n < 0 || o + (size_t)n + 2 >= cap) break; /* reserve footer */
        o += (size_t)snprintf(buf + o, cap - o,
            "%s{\"seq\":%u,\"uptime_s\":%u,\"code\":\"%s\",\"detail\":\"%s\"}",
            i ? "," : "", (unsigned)s_log[idx].seq,
            (unsigned)s_log[idx].uptime_s, code, detail);
    }
    o += (size_t)snprintf(buf + o, cap - o, "]");
    unlock_log();
    return (int)o;
}

/* Plain-text export for GET /api/diag (one-click copy). Oldest first,
   one line per entry: "#<seq> uptime=<s>s <code> <detail>".
   code_filter NULL = all entries, else only that exact code (used for
   the switch-history section). Control chars are sanitised so a stray
   SSID/detail can never break the report structure or inject fake
   lines. Returns bytes written (excluding NUL). Truncation and the
   empty case are marked in-band, never silent. Declared via a local
   extern in portal.c (app.h owned by a parallel change). */
static void text_sanitise(char *dst, size_t cap, const char *src)
{
    size_t o = 0;
    for (size_t i = 0; src[i] && o + 1 < cap; i++) {
        unsigned char c = (unsigned char)src[i];
        dst[o++] = (c < 0x20 || c == 0x7F) ? '.' : (char)c;
    }
    dst[o] = 0;
}

int faultlog_text(char *buf, size_t cap, const char *code_filter)
{
    if (!buf || cap < 48) return 0;
    lock_log();
    size_t o = 0;
    int shown = 0;
    bool truncated = false;
    for (int i = 0; i < s_count; i++) {
        int idx = (s_head - s_count + i + LOG_ENTRIES * 2) % LOG_ENTRIES;
        if (code_filter && strcmp(s_log[idx].code, code_filter) != 0)
            continue;
        char code[24], detail[64];
        text_sanitise(code, sizeof(code), s_log[idx].code);
        text_sanitise(detail, sizeof(detail), s_log[idx].detail);
        int n = snprintf(NULL, 0, "#%u uptime=%us %s %s\n",
                         (unsigned)s_log[idx].seq,
                         (unsigned)s_log[idx].uptime_s, code, detail);
        /* reserve room for the truncation marker */
        if (n < 0 || o + (size_t)n + 40 >= cap) { truncated = true; break; }
        o += (size_t)snprintf(buf + o, cap - o, "#%u uptime=%us %s %s\n",
                              (unsigned)s_log[idx].seq,
                              (unsigned)s_log[idx].uptime_s, code, detail);
        shown++;
    }
    if (truncated)
        o += (size_t)snprintf(buf + o, cap - o,
                              "[truncated: more log entries than fit]\n");
    else if (shown == 0)
        o += (size_t)snprintf(buf + o, cap - o, "(none)\n");
    unlock_log();
    return (int)o;
}

/* v1.4.1: stream lines without holding the mutex during format/send.
   Snapshot under lock (static copy), format unlocked, one bounded
   line at a time. Used by Copy Log so a concurrent NVS persist can
   never convoy the httpd task. */
typedef void (*faultlog_line_cb_t)(void *ctx, const char *line);
void faultlog_text_stream(faultlog_line_cb_t cb, void *ctx,
                          const char *code_filter)
{
    static log_entry_t snap[LOG_ENTRIES];
    lock_log();
    int count = s_count, head = s_head;
    memcpy(snap, s_log, sizeof(snap));
    unlock_log();
    int shown = 0;
    for (int i = 0; i < count; i++) {
        int idx = (head - count + i + LOG_ENTRIES * 2) % LOG_ENTRIES;
        if (code_filter && strcmp(snap[idx].code, code_filter) != 0)
            continue;
        char code[24], detail[64], line[128];
        text_sanitise(code, sizeof(code), snap[idx].code);
        text_sanitise(detail, sizeof(detail), snap[idx].detail);
        snprintf(line, sizeof(line), "#%u uptime=%us %s %s\n",
                 (unsigned)snap[idx].seq,
                 (unsigned)snap[idx].uptime_s, code, detail);
        cb(ctx, line);
        shown++;
    }
    if (shown == 0) cb(ctx, "(none)\n");
}

void faultlog_clear(void)
{
    lock_log();
    s_head = 0;
    s_count = 0;
    memset(s_log, 0, sizeof(s_log));
    persist_locked();
    unlock_log();
}

void faultlog_flush(void)
{
    lock_log();
    s_last_write_ms = now_ms();
    persist_locked();
    unlock_log();
}

void faultlog_suppress_persist(void)
{
    lock_log();
    s_suppress_persist = true;
    s_head = 0;
    s_count = 0;
    memset(s_log, 0, sizeof(s_log));
    unlock_log();
}

/* ---- OTA pending/failed SHA memory (v1.2.0, RESEARCH-v2 item 10) ----
 * Persisted in the same "repeater" NVS namespace, so a full factory
 * erase clears it and a passwords-only reset keeps it. Declared via
 * local extern prototypes in main.c/portal.c (app.h is owned by a
 * parallel change; identical prototypes are harmless if added there).
 * Pending = image confirmed for next boot, not yet proven. Failed =
 * exact SHA that rolled back / crashed; re-upload is rejected. */
static bool ota_sha_valid(const char *sha)
{
    if (!sha || strlen(sha) != 64) return false;
    for (int i = 0; i < 64; i++) {
        char c = sha[i];
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') ||
              (c >= 'A' && c <= 'F')))
            return false;
    }
    return true;
}

static bool ota_nvs_set(const char *k1, const char *v1,
                        const char *k2, const char *v2,
                        const char *k3, const char *v3)
{
    lock_log();
    if (s_suppress_persist) { unlock_log(); return false; }
    nvs_handle_t h = 0;
    bool ok = nvs_open("repeater", NVS_READWRITE, &h) == ESP_OK;
    if (ok && k1) ok = nvs_set_str(h, k1, v1 ? v1 : "") == ESP_OK;
    if (ok && k2) ok = nvs_set_str(h, k2, v2 ? v2 : "") == ESP_OK;
    if (ok && k3) ok = nvs_set_str(h, k3, v3 ? v3 : "") == ESP_OK;
    if (ok) ok = nvs_commit(h) == ESP_OK;
    if (h) nvs_close(h);
    unlock_log();
    return ok;
}

static bool ota_nvs_get(const char *k1, char *o1, size_t c1,
                        const char *k2, char *o2, size_t c2,
                        const char *k3, char *o3, size_t c3)
{
    if (o1 && c1) o1[0] = 0;
    if (o2 && c2) o2[0] = 0;
    if (o3 && c3) o3[0] = 0;
    lock_log();
    if (s_suppress_persist) { unlock_log(); return false; }
    nvs_handle_t h;
    bool ok = false;
    if (nvs_open("repeater", NVS_READONLY, &h) == ESP_OK) {
        size_t len = c1;
        ok = k1 && o1 && c1 &&
             nvs_get_str(h, k1, o1, &len) == ESP_OK && ota_sha_valid(o1);
        if (ok && k2 && o2 && c2) {
            len = c2;
            if (nvs_get_str(h, k2, o2, &len) != ESP_OK) o2[0] = 0;
        }
        if (ok && k3 && o3 && c3) {
            len = c3;
            if (nvs_get_str(h, k3, o3, &len) != ESP_OK) o3[0] = 0;
        }
        nvs_close(h);
    }
    unlock_log();
    return ok;
}

static void ota_nvs_erase(const char *k1, const char *k2, const char *k3)
{
    lock_log();
    if (s_suppress_persist) { unlock_log(); return; }
    nvs_handle_t h;
    if (nvs_open("repeater", NVS_READWRITE, &h) == ESP_OK) {
        if (k1) nvs_erase_key(h, k1); /* NOT_FOUND is fine */
        if (k2) nvs_erase_key(h, k2);
        if (k3) nvs_erase_key(h, k3);
        nvs_commit(h);
        nvs_close(h);
    }
    unlock_log();
}

bool faultlog_ota_pending_set(const char *sha_hex, const char *version,
                              const char *part_label)
{
    if (!ota_sha_valid(sha_hex)) return false;
    return ota_nvs_set("ota_pend_sha", sha_hex, "ota_pend_ver", version,
                       "ota_pend_part", part_label);
}

bool faultlog_ota_pending_get(char *sha, size_t sha_cap,
                              char *version, size_t ver_cap,
                              char *part_label, size_t label_cap)
{
    return ota_nvs_get("ota_pend_sha", sha, sha_cap,
                       "ota_pend_ver", version, ver_cap,
                       "ota_pend_part", part_label, label_cap);
}

void faultlog_ota_pending_clear(void)
{
    ota_nvs_erase("ota_pend_sha", "ota_pend_ver", "ota_pend_part");
}

bool faultlog_ota_failed_set(const char *sha_hex, const char *version)
{
    if (!ota_sha_valid(sha_hex)) return false;
    return ota_nvs_set("ota_fail_sha", sha_hex, "ota_fail_ver", version,
                       NULL, NULL);
}

bool faultlog_ota_failed_get(char *sha, size_t sha_cap,
                             char *version, size_t ver_cap)
{
    return ota_nvs_get("ota_fail_sha", sha, sha_cap,
                       "ota_fail_ver", version, ver_cap, NULL, NULL, 0);
}

void faultlog_ota_failed_clear_if(const char *sha_hex)
{
    char cur[65], ver[32];
    if (sha_hex && faultlog_ota_failed_get(cur, sizeof(cur),
                                           ver, sizeof(ver)) &&
        strcmp(cur, sha_hex) == 0)
        ota_nvs_erase("ota_fail_sha", "ota_fail_ver", NULL);
}

/* ---- Reset-reason history: why did the board restart? ----
 * NVS ring of the last 8 boots. Each entry: esp_reset_reason for that
 * boot, how long the PREVIOUS boot lived (RTC memory, ticked by the
 * supervisor every ~5 s; survives watchdog/panic/software resets and
 * usually brownout, cleared by true power-on), and the intentional
 * cause recorded in RTC just before an esp_restart ("" if none, e.g.
 * watchdog/brownout/power). Written once per boot, so NVS wear is
 * negligible. Shown in the copy log (/api/diag) and /api/status. */
#define RST_HIST_ENTRIES 8
#define RST_RTC_MAGIC 0x52535431u /* 'RST1' */
typedef struct {
    uint32_t seq;
    int32_t reason;          /* esp_reset_reason_t */
    uint32_t prev_uptime_s;  /* 0 = unknown (power-on / first boot) */
    char cause[32];
} rst_entry_t;
typedef struct {
    uint32_t magic;          /* 'RST1' */
    uint32_t seq;
    int32_t head;            /* next write index */
    int32_t count;
    rst_entry_t e[RST_HIST_ENTRIES];
} rst_hist_t;
static rst_hist_t s_rst;
static bool s_rst_loaded;
static bool s_rst_recorded;
/* v1.5.5: RTC_DATA_ATTR is reloaded from flash on every reset
   except deep sleep, so prev_uptime/cause were always 0/none.
   NOINIT survives software/panic/watchdog resets; magic+sanity
   checks reject power-on garbage. */
static RTC_NOINIT_ATTR uint32_t s_rtc_magic;
static RTC_NOINIT_ATTR uint32_t s_rtc_uptime_s;
static RTC_NOINIT_ATTR char s_rtc_cause[32];

static const char *reset_reason_name(int reason)
{
    switch (reason) {
    case ESP_RST_POWERON: return "power_on";
    case ESP_RST_EXT: return "external_pin";
    case ESP_RST_SW: return "software";
    case ESP_RST_PANIC: return "panic";
    case ESP_RST_INT_WDT: return "interrupt_watchdog";
    case ESP_RST_TASK_WDT: return "task_watchdog";
    case ESP_RST_WDT: return "watchdog";
    case ESP_RST_DEEPSLEEP: return "deep_sleep";
    case ESP_RST_BROWNOUT: return "brownout_weak_power";
    case ESP_RST_SDIO: return "sdio";
    default: return "unknown";
    }
}

static void rst_load_locked(void)
{
    if (s_rst_loaded) return;
    s_rst_loaded = true;
    memset(&s_rst, 0, sizeof(s_rst));
    s_rst.magic = RST_RTC_MAGIC;
    nvs_handle_t h;
    if (nvs_open("repeater", NVS_READONLY, &h) == ESP_OK) {
        rst_hist_t tmp;
        size_t len = sizeof(tmp);
        if (nvs_get_blob(h, "rst_hist", &tmp, &len) == ESP_OK &&
            len == sizeof(tmp) && tmp.magic == RST_RTC_MAGIC &&
            tmp.head >= 0 && tmp.head < RST_HIST_ENTRIES &&
            tmp.count >= 0 && tmp.count <= RST_HIST_ENTRIES) {
            s_rst = tmp;
            for (int i = 0; i < RST_HIST_ENTRIES; i++) {
                s_rst.e[i].cause[sizeof(s_rst.e[i].cause) - 1] = 0;
                if (s_rst.e[i].reason < 0 || s_rst.e[i].reason > 15)
                    s_rst.e[i].reason = ESP_RST_UNKNOWN;
            }
        }
        nvs_close(h);
    }
}

void faultlog_rtc_uptime_tick(uint32_t uptime_s)
{
    s_rtc_magic = RST_RTC_MAGIC;
    s_rtc_uptime_s = uptime_s;
}

void faultlog_rtc_cause_set(const char *cause)
{
    s_rtc_magic = RST_RTC_MAGIC;
    snprintf(s_rtc_cause, sizeof(s_rtc_cause), "%s", cause ? cause : "");
}

void faultlog_reset_history_record(void)
{
    lock_log();
    if (s_rst_recorded) { unlock_log(); return; }
    s_rst_recorded = true;
    rst_load_locked();
    uint32_t prev_up = 0;
    char cause[32] = "";
    if (s_rtc_magic == RST_RTC_MAGIC && s_rtc_uptime_s < 31536000u) {
        prev_up = s_rtc_uptime_s;
        s_rtc_cause[sizeof(s_rtc_cause) - 1] = 0;
        snprintf(cause, sizeof(cause), "%s", s_rtc_cause);
    }
    int reason = (int)esp_reset_reason();
    if (reason == ESP_RST_POWERON) { prev_up = 0; cause[0] = 0; }
    rst_entry_t *e = &s_rst.e[s_rst.head];
    e->seq = ++s_rst.seq;
    e->reason = reason;
    e->prev_uptime_s = prev_up;
    snprintf(e->cause, sizeof(e->cause), "%s", cause);
    s_rst.head = (s_rst.head + 1) % RST_HIST_ENTRIES;
    if (s_rst.count < RST_HIST_ENTRIES) s_rst.count++;
    if (!s_suppress_persist) {
        nvs_handle_t h;
        if (nvs_open("repeater", NVS_READWRITE, &h) == ESP_OK) {
            nvs_set_blob(h, "rst_hist", &s_rst, sizeof(s_rst));
            nvs_commit(h);
            nvs_close(h);
        }
    }
    /* Fresh RTC state for this boot. */
    s_rtc_magic = RST_RTC_MAGIC;
    s_rtc_uptime_s = 0;
    s_rtc_cause[0] = 0;
    unlock_log();
    char detail[80];
    snprintf(detail, sizeof(detail), "v%s reset=%s prev_up=%us%s%.20s",
             FW_VERSION, reset_reason_name(reason), (unsigned)prev_up,
             cause[0] ? " cause=" : "", cause);
    faultlog_add("boot", detail);
}

bool faultlog_last_reset(char *reason, size_t reason_cap,
                         char *cause, size_t cause_cap,
                         uint32_t *prev_uptime_s)
{
    lock_log();
    rst_load_locked();
    bool ok = s_rst.count > 0;
    if (ok) {
        int idx = (s_rst.head - 1 + RST_HIST_ENTRIES) % RST_HIST_ENTRIES;
        if (reason && reason_cap)
            snprintf(reason, reason_cap, "%s",
                     reset_reason_name((int)s_rst.e[idx].reason));
        if (cause && cause_cap)
            snprintf(cause, cause_cap, "%s", s_rst.e[idx].cause);
        if (prev_uptime_s) *prev_uptime_s = s_rst.e[idx].prev_uptime_s;
    } else {
        if (reason && reason_cap)
            snprintf(reason, reason_cap, "%s",
                     reset_reason_name((int)esp_reset_reason()));
        if (cause && cause_cap) cause[0] = 0;
        if (prev_uptime_s) *prev_uptime_s = 0;
    }
    unlock_log();
    return ok;
}

int faultlog_reset_history_text(char *buf, size_t cap)
{
    if (!buf || cap < 48) return 0;
    lock_log();
    rst_load_locked();
    size_t o = 0;
    if (s_rst.count == 0)
        o += (size_t)snprintf(buf + o, cap - o, "(no reset history yet)\n");
    for (int i = 0; i < s_rst.count; i++) {
        int idx = (s_rst.head - s_rst.count + i +
                   RST_HIST_ENTRIES * 2) % RST_HIST_ENTRIES;
        char cause[40];
        text_sanitise(cause, sizeof(cause), s_rst.e[idx].cause);
        int n = snprintf(NULL, 0,
            "boot#%u reset=%s prev_uptime=%us cause=%s\n",
            (unsigned)s_rst.e[idx].seq,
            reset_reason_name((int)s_rst.e[idx].reason),
            (unsigned)s_rst.e[idx].prev_uptime_s,
            cause[0] ? cause : "(none recorded)");
        if (n < 0 || o + (size_t)n + 40 >= cap) {
            o += (size_t)snprintf(buf + o, cap - o,
                                  "[truncated: reset history]\n");
            break;
        }
        o += (size_t)snprintf(buf + o, cap - o,
            "boot#%u reset=%s prev_uptime=%us cause=%s\n",
            (unsigned)s_rst.e[idx].seq,
            reset_reason_name((int)s_rst.e[idx].reason),
            (unsigned)s_rst.e[idx].prev_uptime_s,
            cause[0] ? cause : "(none recorded)");
    }
    unlock_log();
    return (int)o;
}

int faultlog_reset_history_json(char *buf, size_t cap)
{
    if (!buf || cap < 3) return 0;
    lock_log();
    rst_load_locked();
    size_t o = 0;
    o += (size_t)snprintf(buf + o, cap - o, "[");
    for (int i = 0; i < s_rst.count; i++) {
        int idx = (s_rst.head - s_rst.count + i +
                   RST_HIST_ENTRIES * 2) % RST_HIST_ENTRIES;
        char cause[96];
        json_escape(cause, sizeof(cause), s_rst.e[idx].cause);
        int n = snprintf(NULL, 0,
            "%s{\"boot\":%u,\"reset\":\"%s\",\"prev_uptime_s\":%u,"
            "\"cause\":\"%s\"}",
            i ? "," : "", (unsigned)s_rst.e[idx].seq,
            reset_reason_name((int)s_rst.e[idx].reason),
            (unsigned)s_rst.e[idx].prev_uptime_s, cause);
        if (n < 0 || o + (size_t)n + 2 >= cap) break;
        o += (size_t)snprintf(buf + o, cap - o,
            "%s{\"boot\":%u,\"reset\":\"%s\",\"prev_uptime_s\":%u,"
            "\"cause\":\"%s\"}",
            i ? "," : "", (unsigned)s_rst.e[idx].seq,
            reset_reason_name((int)s_rst.e[idx].reason),
            (unsigned)s_rst.e[idx].prev_uptime_s, cause);
    }
    o += (size_t)snprintf(buf + o, cap - o, "]");
    unlock_log();
    return (int)o;
}
