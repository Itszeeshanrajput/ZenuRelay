/* ESP32-2432S028 WiFi repeater v1.1.0 — boot, LED, BOOT button, supervisor.
 * Display/touch/SD/audio are NEVER initialised; backlight held off.
 * Fresh code. */
#include "app.h"
#include "driver/gpio.h"
#include "driver/ledc.h"
#include "esp_app_desc.h"
#include "esp_chip_info.h"
#include "esp_flash.h"
#include "esp_heap_caps.h"
#include "esp_log.h"
#include "esp_ota_ops.h"
#include "esp_system.h"
#include "esp_task_wdt.h"
#include "esp_timer.h"
#include "esp_attr.h"
#include "esp_wifi.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "mdns.h"
#include "esp_netif_sntp.h"
#include "lwip/sockets.h"
#include "nvs.h"
#include "nvs_flash.h"
#include <fcntl.h>
#include <stdio.h>
#include <time.h>

static const char *TAG = "main";
volatile bool g_safe_mode;
volatile uint32_t g_boot_ms;
/* v1.2.0 brownout state, read by portal /api/status (extern there). */
volatile bool g_brownout_this_boot;
volatile int g_brownout_count;
volatile bool g_brownout_tx_capped;
/* OTA SHA memory in faultlog.c (local externs; app.h parallel-owned). */
bool faultlog_ota_pending_get(char *sha, size_t sha_cap,
                              char *version, size_t ver_cap,
                              char *part_label, size_t label_cap);
void faultlog_ota_pending_clear(void);
bool faultlog_ota_failed_set(const char *sha_hex, const char *version);
void faultlog_ota_failed_clear_if(const char *sha_hex);
static volatile int s_led_state = 0;

#define PIN_BACKLIGHT 21
#define PIN_LED_R 4
#define PIN_LED_G 16
#define PIN_LED_B 17
#define PIN_BOOT 0

uint32_t now_ms(void) { return (uint32_t)(esp_timer_get_time() / 1000); }

static void boot_counter_set(int v);
void app_clear_boot_counter(void) { boot_counter_set(0); }

void app_request_reboot(const char *reason)
{
    faultlog_rtc_cause_set(reason ? reason : "intentional");
    faultlog_add("reboot", reason ? reason : "");
    faultlog_flush(); /* evidence persisted before reboot */
    app_clear_boot_counter(); /* intentional restart != failed boot */
    vTaskDelay(pdMS_TO_TICKS(500));
    esp_restart();
}

/* RGB LED, active-low, PWM dim. State codes per spec. */
void led_set_state(int state) { s_led_state = state; }

static void led_rgb(int r, int g, int b) /* 0..255 brightness, active low */
{
    ledc_set_duty(LEDC_LOW_SPEED_MODE, LEDC_CHANNEL_0, 255 - r);
    ledc_set_duty(LEDC_LOW_SPEED_MODE, LEDC_CHANNEL_1, 255 - g);
    ledc_set_duty(LEDC_LOW_SPEED_MODE, LEDC_CHANNEL_2, 255 - b);
    ledc_update_duty(LEDC_LOW_SPEED_MODE, LEDC_CHANNEL_0);
    ledc_update_duty(LEDC_LOW_SPEED_MODE, LEDC_CHANNEL_1);
    ledc_update_duty(LEDC_LOW_SPEED_MODE, LEDC_CHANNEL_2);
}

static void led_task(void *arg)
{
    (void)arg;
    int tick = 0;
    for (;;) {
        int dim = g_cfg.led_mode == 2 ? 90 : 28;
        bool fault_state = s_led_state >= 4;
        if (g_cfg.led_mode == 1 && !fault_state) {
            led_rgb(0, 0, 0);
        } else {
            switch (s_led_state) {
            case 0: /* boot: blue pulse */
                led_rgb(0, 0, (tick % 10 < 5) ? dim : 4);
                break;
            case 1: /* setup: blue slow blink */
                led_rgb(0, 0, (tick % 20 < 10) ? dim : 0);
                break;
            case 2: /* connected: green dim solid */
                led_rgb(0, dim, 0);
                break;
            case 3: /* searching: amber slow blink */
                led_rgb((tick % 20 < 10) ? dim : 0, (tick % 20 < 10) ? dim / 2 : 0, 0);
                break;
            case 4: /* error/no internet: red fast blink */
                led_rgb((tick % 6 < 3) ? dim + 40 : 0, 0, 0);
                break;
            case 5: /* safe mode: purple fast blink */
                led_rgb((tick % 6 < 3) ? dim : 0, 0, (tick % 6 < 3) ? dim : 0);
                break;
            case 6: /* OTA: cyan fast */
                led_rgb(0, (tick % 4 < 2) ? dim + 40 : 0, (tick % 4 < 2) ? dim + 40 : 0);
                break;
            default:
                led_rgb(0, 0, 0);
            }
        }
        tick++;
        vTaskDelay(pdMS_TO_TICKS(100));
    }
}

static void board_init(void)
{
    /* Backlight OFF first thing; display never initialised. */
    gpio_config_t out = {
        .pin_bit_mask = (1ULL << PIN_BACKLIGHT),
        .mode = GPIO_MODE_OUTPUT,
    };
    gpio_config(&out);
    gpio_set_level(PIN_BACKLIGHT, 0);
    /* Hold display/touch/SD chip-selects deselected (high), no SPI started.
       CYD CS pins commonly: TFT 15, touch 33, SD 5. Driving high is safe. */
    gpio_config_t cs = {
        .pin_bit_mask = (1ULL << 15) | (1ULL << 33) | (1ULL << 5),
        .mode = GPIO_MODE_OUTPUT,
    };
    gpio_config(&cs);
    gpio_set_level(15, 1);
    gpio_set_level(33, 1);
    gpio_set_level(5, 1);
    /* LED PWM */
    ledc_timer_config_t timer = {
        .speed_mode = LEDC_LOW_SPEED_MODE,
        .duty_resolution = LEDC_TIMER_8_BIT,
        .timer_num = LEDC_TIMER_0,
        .freq_hz = 5000,
        .clk_cfg = LEDC_AUTO_CLK,
    };
    ledc_timer_config(&timer);
    const int pins[3] = { PIN_LED_R, PIN_LED_G, PIN_LED_B };
    for (int i = 0; i < 3; i++) {
        ledc_channel_config_t ch = {
            .gpio_num = pins[i],
            .speed_mode = LEDC_LOW_SPEED_MODE,
            .channel = (ledc_channel_t)i,
            .timer_sel = LEDC_TIMER_0,
            .duty = 255, /* off (active low) */
            .hpoint = 0,
        };
        ledc_channel_config(&ch);
    }
    gpio_config_t boot = {
        .pin_bit_mask = (1ULL << PIN_BOOT),
        .mode = GPIO_MODE_INPUT,
        .pull_up_en = GPIO_PULLUP_ENABLE,
        .pull_down_en = GPIO_PULLDOWN_DISABLE,
        .intr_type = GPIO_INTR_DISABLE,
    };
    gpio_config(&boot);
    if (xTaskCreatePinnedToCore(led_task, "led", 2048, NULL, 2, NULL,
                                1) != pdPASS)
        ESP_LOGE(TAG, "led task create FAILED");
}

static void boot_counter_set(int v);

/* BOOT gestures (post-boot only): short = exit safe mode/status,
 * 5 s = recovery (password reset, config kept), 15 s = factory erase.
 * Release cancels. */
static bool boot_pressed_debounced(void)
{
    /* Debounce: 3 stable low samples 20 ms apart. */
    for (int i = 0; i < 3; i++) {
        if (gpio_get_level(PIN_BOOT) != 0) return false;
        vTaskDelay(pdMS_TO_TICKS(20));
    }
    return gpio_get_level(PIN_BOOT) == 0;
}

static void boot_button_task(void *arg)
{
    (void)arg;
    vTaskDelay(pdMS_TO_TICKS(500)); /* brief strapping settle only */
    ESP_LOGI(TAG, "BOOT button task up: GPIO0 level=%d (1=released, 0=pressed)", gpio_get_level(PIN_BOOT));
    for (;;) {
        if (boot_pressed_debounced()) {
            uint32_t start = now_ms();
            bool recovery_done = false;
            bool factory_pending = false;
            int logged_s = 0;
            ESP_LOGW(TAG, "BOOT pressed (GPIO0=0), hold 5s=password reset, 15s=factory erase");
            while (gpio_get_level(PIN_BOOT) == 0) {
                uint32_t held = now_ms() - start;
                if (held >= 15000 && !factory_pending) {
                    factory_pending = true;
                    led_set_state(4);
                    ESP_LOGW(TAG, "BOOT 15s: factory erase armed, RELEASE button to reboot");
                }
                if (held >= 5000 && !recovery_done) {
                    recovery_done = true;
                    led_set_state(1);
                    ESP_LOGW(TAG, "BOOT 5s: recovery window (keep holding 15s = factory erase)");
                }
                int held_s = (int)(held / 1000);
                if (held_s > logged_s) {
                    logged_s = held_s;
                    ESP_LOGW(TAG, "BOOT held %d s", held_s);
                }
                vTaskDelay(pdMS_TO_TICKS(50));
            }
            /* Wait for stable release before any reboot: rebooting with
               GPIO0 still held drops the chip into download mode. */
            vTaskDelay(pdMS_TO_TICKS(100));
            uint32_t held = now_ms() - start;
            ESP_LOGW(TAG, "BOOT released after %u ms", (unsigned)held);
            if (factory_pending) {
                faultlog_add("factory_reset", "BOOT held 15s");
                faultlog_flush();
                bool erased = config_factory_erase(false);
                if (!erased) {
                    /* Erase failed: do NOT reboot into the old config
                       pretending factory reset worked. Stay up, AP+
                       portal alive, error visible in copy log. */
                    led_set_state(4);
                    faultlog_add("factory_reset",
                                 "ERASE FAILED, not rebooting, retry BOOT 15s");
                    ESP_LOGE(TAG, "factory erase FAILED, staying up");
                } else {
                    faultlog_suppress_persist(); /* log must not resurrect */
                    faultlog_rtc_cause_set("factory reset BOOT 15s");
                    ESP_LOGW(TAG, "factory erase verified, rebooting");
                    vTaskDelay(pdMS_TO_TICKS(300));
                    esp_restart();
                }
            } else if (held >= 5000) {
                if (!config_factory_erase(true)) {
                    led_set_state(4);
                    faultlog_add("recovery",
                                 "password erase FAILED, not rebooting");
                    ESP_LOGE(TAG, "recovery erase FAILED, staying up");
                } else {
                    faultlog_add("recovery", "BOOT 5s: admin password cleared, setup reopened");
                    app_request_reboot("recovery window");
                }
            } else if (held >= 200) {
                portal_clear_login_guard();
                portal_open_setup_window(); /* rearm setup/OTA 10 min */
                if (g_safe_mode) {
                    g_safe_mode = false;
                    boot_counter_set(0); /* safe-mode exit resets counter */
                    faultlog_add("safe_mode", "exited by BOOT short press");
                }
                if (!g_cfg.configured) {
                    led_set_state(1);
                    faultlog_add("setup", "setup re-armed 10min by BOOT short press");
                }
            }
        }
        vTaskDelay(pdMS_TO_TICKS(100));
    }
}

/* Boot-failure counter / safe mode / OTA mark-valid / supervisor. */
static int boot_counter_get(void)
{
    nvs_handle_t h;
    int32_t v = 0;
    if (nvs_open("repeater", NVS_READONLY, &h) == ESP_OK) {
        nvs_get_i32(h, "boot_fail", &v);
        nvs_close(h);
    }
    return v;
}
static void boot_counter_set(int v)
{
    nvs_handle_t h;
    if (nvs_open("repeater", NVS_READWRITE, &h) == ESP_OK) {
        nvs_set_i32(h, "boot_fail", v);
        nvs_commit(h);
        nvs_close(h);
    }
}

static bool portal_self_probe(void)
{
    int s = socket(AF_INET, SOCK_STREAM, 0);
    if (s < 0) return false;
    struct timeval tv = { .tv_sec = 2, .tv_usec = 0 };
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    struct sockaddr_in dst = { .sin_family = AF_INET, .sin_port = htons(80) };
    dst.sin_addr.s_addr = htonl(0x7F000001u);
    bool ok = false;
    uint32_t probe_start = now_ms();
    /* Bounded connect: a wedged httpd must not stall the supervisor
       (and its watchdog feed) in a blocking connect/recv trickle. */
    int flags = fcntl(s, F_GETFL, 0);
    fcntl(s, F_SETFL, flags | O_NONBLOCK);
    bool connected = connect(s, (struct sockaddr *)&dst, sizeof(dst)) == 0;
    if (!connected) {
        fd_set wf; FD_ZERO(&wf); FD_SET(s, &wf);
        struct timeval ctv = { .tv_sec = 2, .tv_usec = 0 };
        int err = 0; socklen_t elen = sizeof(err);
        connected = select(s + 1, NULL, &wf, NULL, &ctv) > 0 &&
                    getsockopt(s, SOL_SOCKET, SO_ERROR, &err, &elen) == 0 &&
                    err == 0;
    }
    fcntl(s, F_SETFL, flags);
    if (connected) {
        const char *req = "GET /api/session HTTP/1.0\r\nHost: 127.0.0.1\r\n\r\n";
        if (send(s, req, strlen(req), 0) > 0) {
            char buf[768];
            int total = 0, n;
            while (total < (int)sizeof(buf) - 1 &&
                   now_ms() - probe_start < 3500 &&
                   (n = recv(s, buf + total, sizeof(buf) - 1 - total, 0)) > 0)
                total += n;
            buf[total] = 0;
            /* Validate the API itself, not just a socket: 200 + version
               + setup field. This catches dead-API-handler regressions. */
            ok = total > 0 &&
                 (strstr(buf, "HTTP/1.1 200") != NULL ||
                  strstr(buf, "HTTP/1.0 200") != NULL) &&
                 strstr(buf, "\"version\"") != NULL &&
                 strstr(buf, FW_VERSION) != NULL &&
                 strstr(buf, "\"setup\"") != NULL;
        }
    }
    close(s);
    return ok;
}

static bool heap_reboot_allowed(void)
{
    time_t now = time(NULL);
    if (now < 1700000000) return true; /* no wall clock yet; guard already requires 1 h uptime */
    nvs_handle_t h;
    if (nvs_open("repeater", NVS_READWRITE, &h) != ESP_OK) return true;
    int64_t last = 0;
    nvs_get_i64(h, "heap_reboot_ts", &last);
    bool allowed = !last || now - (time_t)last >= 86400;
    if (allowed) {
        nvs_set_i64(h, "heap_reboot_ts", (int64_t)now);
        nvs_commit(h);
    }
    nvs_close(h);
    return allowed;
}


/* ---- v1.2.0 reliability helpers (RESEARCH-v2 items 8 + 10) ---- */

/* Brownout TX cap: 52 quarter-dBm = 13 dBm for this boot only. Called
   every supervisor pass because wifi_mgr reapplies configured TX power
   on AP-settings saves; main.c re-asserts the cap after any such save.
   Only ever lowers power, never raises it. */
static void brownout_tx_cap_apply(void)
{
    int cap = logic_brownout_cap_qdbm(g_brownout_this_boot,
                                      g_brownout_count, now_ms() / 1000);
    if (!cap) return;
    int8_t cur = 0;
    if (esp_wifi_get_max_tx_power(&cur) != ESP_OK) return;
    if (cur > cap) {
        if (esp_wifi_set_max_tx_power(cap) == ESP_OK &&
            !g_brownout_tx_capped)
            ESP_LOGW(TAG, "brownout boot: TX power capped %d -> %d qdBm (ladder)",
                     cur, cap);
        else if (!g_brownout_tx_capped)
            ESP_LOGW(TAG, "brownout boot: TX cap set failed (cur %d qdBm)", cur);
    }
    if (esp_wifi_get_max_tx_power(&cur) == ESP_OK)
        g_brownout_tx_capped = cur <= cap;
}

/* Portal-dead reboot guard: max 1 graceful reboot per 6 h.
   Two layers, because wall clock may never sync (no internet):
   - RTC memory episode flag survives esp_restart: one portal-dead
     reboot, then no more until the portal is seen alive again
     (power cycle also clears RTC, which is a user intervention).
   - NVS wall-clock stamp enforces 6 h across episodes when SNTP
     time is available. */
#define PORTAL_REBOOT_RTC_MAGIC 0x52505431u /* 'RPT1' */
static RTC_NOINIT_ATTR uint32_t s_portal_reboot_rtc_magic; /* v1.5.5 DATA_ATTR reloads on reset */
static RTC_NOINIT_ATTR uint32_t s_portal_reboot_rtc_episode;

static bool portal_reboot_guard_allows(void)
{
    if (s_portal_reboot_rtc_magic == PORTAL_REBOOT_RTC_MAGIC &&
        s_portal_reboot_rtc_episode)
        return false; /* already rebooted for this dead episode */
    time_t now = time(NULL);
    if (now < 1700000000) return true; /* no clock: RTC layer guards */
    nvs_handle_t h;
    if (nvs_open("repeater", NVS_READONLY, &h) != ESP_OK) return true;
    int64_t last = 0;
    nvs_get_i64(h, "portal_rb_ts", &last);
    nvs_close(h);
    return !last || now - (time_t)last >= 6 * 3600;
}

static void portal_reboot_guard_stamp(void)
{
    s_portal_reboot_rtc_magic = PORTAL_REBOOT_RTC_MAGIC;
    s_portal_reboot_rtc_episode = 1;
    time_t now = time(NULL);
    if (now < 1700000000) return;
    nvs_handle_t h;
    if (nvs_open("repeater", NVS_READWRITE, &h) == ESP_OK) {
        nvs_set_i64(h, "portal_rb_ts", (int64_t)now);
        nvs_commit(h);
        nvs_close(h);
    }
}

static void portal_reboot_episode_clear(void)
{
    if (s_portal_reboot_rtc_magic == PORTAL_REBOOT_RTC_MAGIC)
        s_portal_reboot_rtc_episode = 0;
}

/* Graceful reboot that does NOT clear the boot-failure counter
   (app_request_reboot clears it): a portal-dead escalation must not
   defeat safe-mode entry if the firmware is fundamentally broken.
   esp_restart is a SW reset, so the counter is not incremented
   either; it simply stays where it was. */
static void graceful_reboot_keep_boot_counter(const char *reason)
{
    faultlog_rtc_cause_set(reason ? reason : "intentional");
    faultlog_add("reboot", reason ? reason : "");
    faultlog_flush();
    vTaskDelay(pdMS_TO_TICKS(500));
    esp_restart();
}

static bool has_enabled_uplink(void)
{
    for (int i = 0; i < MAX_UPLINKS; i++)
        if (g_cfg.uplinks[i].ssid[0] && g_cfg.uplinks[i].enabled)
            return true;
    return false;
}

/* Boot-time OTA pending attribution. A pending record exists from
   confirm-reboot until the new image marks itself valid.
   - Running partition == pending partition: we ARE the new image;
     supervisor clears the record on mark-valid (or here if the image
     is already valid, e.g. crash in the tiny clear window).
   - Running partition != pending: the new image rolled back or
     never took. Blacklist its SHA only on crash/watchdog evidence;
     power-on/brownout/software resets are ambiguous (power cut or
     user restart during pending-verify also rolls back), so those
     clear the record WITHOUT blacklisting and retry stays allowed. */
static void ota_pending_boot_check(void)
{
    char sha[65], ver[32], label[24];
    if (!faultlog_ota_pending_get(sha, sizeof(sha), ver, sizeof(ver),
                                  label, sizeof(label)))
        return;
    const esp_partition_t *running = esp_ota_get_running_partition();
    if (running && label[0] && strcmp(running->label, label) == 0) {
        esp_ota_img_states_t state;
        if (esp_ota_get_state_partition(running, &state) == ESP_OK &&
            state != ESP_OTA_IMG_PENDING_VERIFY) {
            faultlog_ota_pending_clear();
            faultlog_ota_failed_clear_if(sha);
            faultlog_add("ota", "pending record cleared (image already valid)");
        }
        return; /* pending-verify: supervisor decides */
    }
    esp_reset_reason_t rr = esp_reset_reason();
    bool crash = rr == ESP_RST_PANIC || rr == ESP_RST_INT_WDT ||
                 rr == ESP_RST_TASK_WDT || rr == ESP_RST_WDT;
    if (crash) {
        faultlog_ota_failed_set(sha, ver);
        char detail[80];
        snprintf(detail, sizeof(detail),
                 "v%s rolled back after crash, SHA blacklisted", ver);
        faultlog_add("ota_fail", detail);
    } else {
        char detail[80];
        snprintf(detail, sizeof(detail),
                 "v%s pending cleared, reset %d, retry allowed",
                 ver, (int)rr);
        faultlog_add("ota", detail);
    }
    faultlog_ota_pending_clear();
}

static void supervisor_task(void *arg)
{
    (void)arg;
    esp_task_wdt_add(NULL);
    bool boot_marked_good = false;
    bool ota_checked = false;
    int portal_restarts_hour = 0;
    int probe_ok_streak = 0;
    int probe_fail_streak = 0;
    uint32_t hour_start = now_ms();
    uint32_t safe_since = g_safe_mode ? now_ms() : 0;
    uint32_t last_probe_ok_ms = 0;
    uint32_t last_probe_ms = 0;
    uint32_t low_heap_since = 0;
    uint32_t portal_dead_since_ms = 0;
    uint32_t portal_dead_floor_ms = 0; /* upload/startup grace floor */
    bool portal_dead_guard_logged = false;
    uint32_t ota_ip_since_uptime = 0;
    bool ota_probe_attempted = false;
    uint32_t last_wifi_hb = wifi_mgr_heartbeat();
    uint32_t last_wifi_hb_change_ms = now_ms();
    for (;;) {
        vTaskDelay(pdMS_TO_TICKS(5000));
        uint32_t now = now_ms();
        uint32_t uptime = (now - g_boot_ms) / 1000;
        uint32_t hb = wifi_mgr_heartbeat();
        if (hb != last_wifi_hb) {
            last_wifi_hb = hb;
            last_wifi_hb_change_ms = now;
        }
        /* Always feed the task watchdog: the supervisor itself is
           alive. Previously feeding stopped when the wifi manager
           heartbeat stalled >10 s (easy during probe timeouts at
           weak RSSI), so TWDT panicked and rebooted the board,
           killing the AP for an uplink problem. A stalled manager
           is now logged and left alone while AP+portal are up;
           only the portal-dead path below may reboot (guarded). */
        esp_task_wdt_reset();
        faultlog_rtc_uptime_tick(uptime);
        {
            static bool hb_stale_logged;
            uint32_t hb_age = now - last_wifi_hb_change_ms;
            if (uptime > 60 && hb_age > 30000 && !hb_stale_logged) {
                hb_stale_logged = true;
                char d[56];
                snprintf(d, sizeof(d),
                         "wifi_mgr heartbeat stale %us, AP kept up",
                         (unsigned)(hb_age / 1000));
                faultlog_add("wifi_mgr", d);
            } else if (hb_age < 10000 && hb_stale_logged) {
                hb_stale_logged = false;
                faultlog_add("wifi_mgr", "heartbeat recovered, no reboot");
            }
        }
        brownout_tx_cap_apply(); /* no-op unless brownout boot */
        if (now - hour_start > 3600000) {
            hour_start = now;
            portal_restarts_hour = 0;
        }
        /* Active portal probe every 15 s: success earned after boot. */
        if (uptime >= 15 && !portal_busy_upload() &&
            now - last_probe_ms >= 15000) {
            last_probe_ms = now;
            if (portal_self_probe()) {
                probe_ok_streak++;
                probe_fail_streak = 0;
                last_probe_ok_ms = now;
            } else {
                probe_ok_streak = 0;
                probe_fail_streak++;
                if (uptime > 60 && probe_fail_streak >= 2 && portal_restarts_hour < 3) {
                    probe_fail_streak = 0;
                    portal_restarts_hour++;
                    portal_restart();
                }
            }
        }
        bool portal_alive = probe_ok_streak >= 2 && last_probe_ok_ms &&
                            now - last_probe_ok_ms < 45000;
        bool wifi_alive = now - last_wifi_hb_change_ms < 10000;
        /* Supervisor escalation (RESEARCH-v2 item 8): portal confirmed
           dead for 5 min AND the hourly restart cap (3) is exhausted
           -> one graceful reboot, max 1 per 6 h (guard above). Upload
           in progress pauses probing, so it also pauses the dead
           clock; a live portal ends the episode. */
        if (portal_alive) {
            portal_dead_since_ms = 0;
            portal_dead_guard_logged = false;
            portal_reboot_episode_clear();
        } else if (portal_busy_upload() || uptime <= 60) {
            portal_dead_since_ms = 0;
            portal_dead_floor_ms = now; /* portal served the upload */
        } else if (probe_fail_streak >= 2 && !portal_dead_since_ms) {
            /* Dead since last good probe, or since the 60 s startup
               grace if the portal was never alive this boot. The
               restart path resets probe_fail_streak, so in practice
               this arms on 2 fresh failures after the restart cap is
               exhausted, backdated to the last good probe. */
            portal_dead_since_ms = last_probe_ok_ms
                ? last_probe_ok_ms : g_boot_ms + 60000;
            if ((int32_t)(portal_dead_since_ms - portal_dead_floor_ms) < 0)
                portal_dead_since_ms = portal_dead_floor_ms;
            if ((int32_t)(portal_dead_since_ms - now) > 0)
                portal_dead_since_ms = now;
        }
        if (portal_dead_since_ms && portal_restarts_hour >= 3 &&
            now - portal_dead_since_ms >= 300000 &&
            !portal_busy_upload()) {
            if (portal_reboot_guard_allows()) {
                portal_reboot_guard_stamp();
                faultlog_add("portal",
                             "dead 5min after restart cap, graceful reboot");
                graceful_reboot_keep_boot_counter(
                    "portal dead 5min after restart cap");
            } else if (!portal_dead_guard_logged) {
                portal_dead_guard_logged = true;
                faultlog_add("portal",
                             "dead but reboot guard active (max 1/6h)");
            }
        }
        if (!boot_marked_good && uptime >= 60 && portal_alive && wifi_alive &&
            !g_safe_mode && wifi_mgr_ap_up()) {
            boot_marked_good = true;
            boot_counter_set(0);
            ESP_LOGI(TAG, "boot marked good (portal probe + manager heartbeat)");
        }
        /* OTA mark-valid (strengthened, RESEARCH-v2 item 10): retry
           every supervisor pass until criteria are met or the 180 s
           rollback deadline. Base: not safe, AP up, portal API probe
           OK, manager alive. Configured: also NAT ok AND a STA
           connect attempt evidenced (last_switch_reason is set on
           every connect_to, incl. boot; or connected/has-IP/current
           uplink) AND, if STA already has an IP, an internet probe
           attempted (probe result fields, or 15 s with IP, which
           covers the manager 10 s probe cycle even if all probes
           fail). Internet SUCCESS is never required: router off /
           no internet must not roll back good firmware. Setup mode
           (unconfigured) and configured-with-no-enabled-uplink mark
           valid on base (+NAT when configured) alone. */
        if (!ota_checked && uptime >= 20) {
            const esp_partition_t *running = esp_ota_get_running_partition();
            esp_ota_img_states_t state;
            if (!running || esp_ota_get_state_partition(running, &state) != ESP_OK ||
                state != ESP_OTA_IMG_PENDING_VERIFY) {
                ota_checked = true;
            } else {
                wifi_status_t st;
                wifi_mgr_get_status(&st);
                if (st.sta_has_ip && !ota_ip_since_uptime)
                    ota_ip_since_uptime = uptime;
                if (st.internet_ok || st.dns_ok ||
                    st.latency_net_ms >= 0 || st.loss_pct >= 0 ||
                    (ota_ip_since_uptime &&
                     uptime - ota_ip_since_uptime >= 15))
                    ota_probe_attempted = true;
                bool base = portal_alive && wifi_alive && !g_safe_mode &&
                            wifi_mgr_ap_up() && portal_api_registered();
                bool setup_mode = !g_cfg.configured;
                bool uplink_cfg = has_enabled_uplink();
                bool attempt = st.sta_connected || st.sta_has_ip ||
                               st.current_uplink >= 0 ||
                               st.switch_count > 0 ||
                               st.last_switch_reason[0] != 0;
                bool nat_attempt_ok = st.nat_ok &&
                    (!uplink_cfg || attempt) &&
                    (!uplink_cfg || !st.sta_has_ip || ota_probe_attempted);
                if (base && (setup_mode || nat_attempt_ok)) {
                    ota_checked = true;
                    esp_ota_mark_app_valid_cancel_rollback();
                    app_clear_boot_counter();
                    char psha[65], pver[32], plabel[24];
                    if (faultlog_ota_pending_get(psha, sizeof(psha),
                                                 pver, sizeof(pver),
                                                 plabel, sizeof(plabel)))
                        faultlog_ota_failed_clear_if(psha);
                    faultlog_ota_pending_clear();
                    faultlog_add("ota", setup_mode
                        ? "new firmware marked valid (setup mode, API+AP ok)"
                        : uplink_cfg
                        ? "new firmware marked valid (NAT ok + connect/probe attempted)"
                        : "new firmware marked valid (NAT ok, no uplink configured)");
                    faultlog_flush();
                } else if (uptime >= 180 && !portal_busy_upload()) {
                    ota_checked = true;
                    char why[56];
                    snprintf(why, sizeof(why),
                             "rollback p=%d w=%d ap=%d nat=%d att=%d prb=%d safe=%d",
                             portal_alive, wifi_alive, wifi_mgr_ap_up(),
                             st.nat_ok, attempt, ota_probe_attempted,
                             g_safe_mode);
                    /* Attribute this exact SHA as failed BEFORE the
                       rollback reboot, so re-upload is rejected. */
                    char psha[65], pver[32], plabel[24];
                    if (faultlog_ota_pending_get(psha, sizeof(psha),
                                                 pver, sizeof(pver),
                                                 plabel, sizeof(plabel)))
                        faultlog_ota_failed_set(psha, pver);
                    faultlog_ota_pending_clear();
                    faultlog_add("ota_fail", why);
                    faultlog_flush();
                    esp_ota_mark_app_invalid_rollback_and_reboot();
                    app_request_reboot("OTA rollback failed to reboot");
                }
            }
        }
        if (g_safe_mode) {
            /* No timed auto-reboot: safe mode keeps AP+portal+OTA up,
               and a 10-min reboot loop made the AP vanish on a timer.
               Exit via portal button, BOOT short press, or OTA. */
            if (!safe_since) {
                safe_since = now;
                faultlog_add("safe_mode",
                             "staying up (no auto-reboot), exit via portal/BOOT");
            }
        } else {
            safe_since = 0;
        }
        size_t largest = heap_caps_get_largest_free_block(MALLOC_CAP_DEFAULT);
        if (uptime > 3600 && largest < 8192 && esp_get_free_heap_size() < 30000) {
            if (!low_heap_since) low_heap_since = now;
            else if (now - low_heap_since > 300000) {
                if (heap_reboot_allowed()) {
                    faultlog_add("heap", "largest block critically low, graceful reboot");
                    app_request_reboot("heap fragmentation guard");
                }
                faultlog_add("heap", "low heap but daily reboot guard active");
                low_heap_since = now;
            }
        } else {
            low_heap_since = 0;
        }
    }
}

void app_main(void)
{
    g_boot_ms = now_ms();
    board_init();
    led_set_state(0);
    ESP_LOGI(TAG, "ESP32 Repeater v%s booting (display off by design)", FW_VERSION);
    esp_chip_info_t chip;
    esp_chip_info(&chip);
    uint32_t flash = 0;
    esp_flash_get_size(NULL, &flash);
    ESP_LOGI(TAG, "chip rev %d, cores %d, flash %u MB, PSRAM %s, reset reason %d",
             chip.revision, chip.cores, (unsigned)(flash / (1024 * 1024)),
             heap_caps_get_total_size(MALLOC_CAP_SPIRAM) ? "yes" : "no",
             (int)esp_reset_reason());
    if (esp_reset_reason() == ESP_RST_BROWNOUT)
        ESP_LOGW(TAG, "BROWNOUT reset: power supply/cable too weak (use 5V/2A, short thick cable)");

    esp_err_t err = nvs_flash_init();
    bool nvs_ok = err == ESP_OK;
    if (!nvs_ok) {
        /* Never auto-wipe config. Safe mode keeps AP+portal+OTA for recovery;
           only explicit BOOT-15s / portal factory reset may erase NVS. */
        g_safe_mode = true;
        led_set_state(5);
        ESP_LOGE(TAG, "NVS init failed (%s): safe mode, config NOT erased",
                 esp_err_to_name(err));
    }
    config_load();
    faultlog_init();
    faultlog_reset_history_record(); /* boot entry: reset+prev_up+cause */
    g_brownout_this_boot = esp_reset_reason() == ESP_RST_BROWNOUT;
    if (nvs_ok) {
        /* Persistent brownout counter for portal banner/status. */
        nvs_handle_t h;
        int32_t bc = 0;
        if (nvs_open("repeater", NVS_READWRITE, &h) == ESP_OK) {
            nvs_get_i32(h, "brownout_cnt", &bc);
            if (g_brownout_this_boot && bc < 999999) {
                bc++;
                nvs_set_i32(h, "brownout_cnt", bc);
                nvs_commit(h);
            }
            nvs_close(h);
        }
        g_brownout_count = bc < 0 ? 0 : bc;
    }
    if (g_brownout_this_boot) {
        char detail[80];
        snprintf(detail, sizeof(detail),
                 "weak power/cable, count=%d, TX ladder cap this boot",
                 g_brownout_count);
        faultlog_add("brownout", detail);
    }
    if (nvs_ok) ota_pending_boot_check();

    /* Boot-failure counter: power-on, intentional SW restart and
       BROWNOUT are not firmware failures (brownout = weak PSU/cable,
       counted separately above, TX capped this boot; counting it
       pushed healthy firmware into safe mode). Crash/watchdog boots
       count. Intentional restarts, OTA confirm and safe-mode exit
       clear it; supervisor clears it once healthy. */
    int fails = nvs_ok ? boot_counter_get() : 0;
    if (nvs_ok && esp_reset_reason() != ESP_RST_POWERON &&
        esp_reset_reason() != ESP_RST_SW &&
        esp_reset_reason() != ESP_RST_BROWNOUT) {
        fails++;
        boot_counter_set(fails);
    }
    ESP_LOGI(TAG, "boot_fail counter=%d reset_reason=%d", fails,
             (int)esp_reset_reason());
    if (!nvs_ok)
        faultlog_add("nvs", "NVS unavailable: safe mode, config not erased");
    if (fails >= 5) {
        g_safe_mode = true;
        led_set_state(5);
        faultlog_add("safe_mode", "5 failed boots: AP+portal+OTA only, exits: portal/BOOT/auto-10min/OTA");
        ESP_LOGW(TAG, "SAFE MODE (exits: portal button, BOOT short press, auto after 10 min, OTA)");
    }

    if (xTaskCreatePinnedToCore(boot_button_task, "boot_btn", 3072, NULL,
                                3, NULL, 1) != pdPASS) {
        ESP_LOGE(TAG, "boot_btn task create FAILED");
        faultlog_add("task", "boot_btn task create FAILED");
    }
    /* Supervisor EARLY (before WiFi/portal): if either hangs during
       start, the watchdog/probe machinery already exists. */
    if (xTaskCreatePinnedToCore(supervisor_task, "supervisor", 6144, NULL,
                                4, NULL, 1) != pdPASS) {
        ESP_LOGE(TAG, "supervisor task create FAILED");
        faultlog_add("task", "supervisor task create FAILED");
    }
    wifi_mgr_start();
    brownout_tx_cap_apply(); /* immediate cap; supervisor re-asserts */
    if (!g_cfg.configured) portal_arm_setup_30min();
    portal_start();
    /* mDNS convenience name; raw IP always works */
    if (mdns_init() == ESP_OK) {
        mdns_hostname_set("repeater");
        mdns_instance_name_set("ESP32 Repeater");
        mdns_service_add(NULL, "_http", "_tcp", 80, NULL, 0);
        /* Advertise only on repeater AP side, not upstream LAN. */
        if (wifi_mgr_sta_netif())
            mdns_unregister_netif((esp_netif_t *)wifi_mgr_sta_netif());
        if (wifi_mgr_ap_netif())
            mdns_netif_action((esp_netif_t *)wifi_mgr_ap_netif(),
                              MDNS_EVENT_ENABLE_IP4 | MDNS_EVENT_ANNOUNCE_IP4);
    }
    /* SNTP background only; failure affects nothing (monotonic timers) */
    esp_sntp_config_t sntp_cfg = ESP_NETIF_SNTP_DEFAULT_CONFIG("pool.ntp.org");
    sntp_cfg.server_from_dhcp = true;
    sntp_cfg.renew_servers_after_new_IP = true;
    sntp_cfg.wait_for_sync = false;
    esp_netif_sntp_init(&sntp_cfg);
    {
        uint32_t ap = logic_ap_ip_host_order(g_cfg.ap_subnet_octet);
        ESP_LOGI(TAG, "ready: portal http://%u.%u.%u.%u (http://repeater.local)",
                 (unsigned)(ap >> 24), (unsigned)((ap >> 16) & 255),
                 (unsigned)((ap >> 8) & 255), (unsigned)(ap & 255));
    }
}
