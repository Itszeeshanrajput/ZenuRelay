/* A/B CRC-protected config in NVS. Fresh code.
 * Power cut during save leaves old OR new config, never blank. */
#include "app.h"
#include "esp_log.h"
#include "esp_random.h"
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"
#include "nvs.h"
#include "nvs_flash.h"
#include <stdlib.h>
#include <stddef.h>

static const char *TAG = "config";
app_config_t g_cfg;
#define CFG_MAGIC 0x52505431u /* RPT1 */
static SemaphoreHandle_t s_mutex;
/* v1.1.0 P0: config is ~1.6 KB; the old save/load put several copies on
   the stack (7344 B frame -> overflow on the 8 KB httpd stack). All
   scratch now lives here, only ever touched under s_mutex. */
static app_config_t s_scratch;
static app_config_t s_candidate;
static uint32_t s_cfg_gen;        /* bumped on every save/commit */
static uint32_t s_candidate_gen;  /* gen when candidate began */

static void ensure_mutex(void)
{
    if (!s_mutex) s_mutex = xSemaphoreCreateRecursiveMutex();
}

void config_lock(void)
{
    ensure_mutex();
    if (s_mutex) xSemaphoreTakeRecursive(s_mutex, portMAX_DELAY);
}

void config_unlock(void)
{
    if (s_mutex) xSemaphoreGiveRecursive(s_mutex);
}

void config_defaults(app_config_t *c)
{
    memset(c, 0, sizeof(*c));
    c->magic = CFG_MAGIC;
    c->schema = 1;
    c->seq = 0;
    c->configured = 0;
    strcpy(c->ap_ssid, "MyRepeater");
    c->pin_index = -1;
    c->sensitivity = 1; /* balanced */
    c->mode = 0;
    c->led_mode = 0;
    c->language = 0;
    c->max_clients = 8;
    c->ht20_only = 1; /* v1.6.1: HT20 permanent, field ignored */
    c->ap_subnet_octet = 8;
    strcpy(c->country, "PK"); /* user in Pakistan: ch1-13, full legal TX */
    c->tx_power_dbm = 0;
    for (int i = 0; i < MAX_UPLINKS; i++) {
        c->uplinks[i].enabled = 1;
        c->uplinks[i].priority = 5;
        c->uplinks[i].last_rssi = -90;
    }
}

static void sanitize(app_config_t *c)
{
    c->configured = c->configured ? 1 : 0;
    c->ap_ssid[sizeof(c->ap_ssid) - 1] = 0;
    c->ap_password[sizeof(c->ap_password) - 1] = 0;
    if (!logic_valid_ssid(c->ap_ssid)) strcpy(c->ap_ssid, "MyRepeater");
    if (c->ap_password[0] && !logic_valid_password(c->ap_password))
        c->ap_password[0] = 0;
    c->sensitivity = (uint8_t)logic_clamp_int(c->sensitivity, 0, 2);
    c->mode = (uint8_t)logic_clamp_int(c->mode, 0, 1);
    c->led_mode = (uint8_t)logic_clamp_int(c->led_mode, 0, 2);
    c->language = (uint8_t)logic_clamp_int(c->language, 0, 1);
    c->hide_ssid = c->hide_ssid ? 1 : 0;
    c->max_clients = (uint8_t)logic_clamp_int(c->max_clients, 1, MAX_CLIENTS_CAP);
    c->ht20_only = c->ht20_only ? 1 : 0;
    c->refresh_clients_on_switch = c->refresh_clients_on_switch ? 1 : 0;
    c->portal_from_uplink = c->portal_from_uplink ? 1 : 0;
    c->country[2] = 0;
    if (!logic_country_supported(c->country)) strcpy(c->country, "PK");
    /* TX: 0 = auto (capped 17 dBm in wifi_mgr), explicit clamped 2..20 */
    if (c->tx_power_dbm != 0)
        c->tx_power_dbm = (int8_t)logic_clamp_int(c->tx_power_dbm, 2, 20);
    for (int i = 0; i < MAX_UPLINKS; i++) {
        uplink_cfg_t *u = &c->uplinks[i];
        u->ssid[sizeof(u->ssid) - 1] = 0;
        u->password[sizeof(u->password) - 1] = 0;
        if (u->ssid[0] && !logic_valid_ssid(u->ssid)) memset(u, 0, sizeof(*u));
        if (u->password[0] && !logic_valid_password(u->password))
            u->password[0] = 0;
        u->enabled = u->enabled ? 1 : 0;
        u->priority = (uint8_t)logic_clamp_int(u->priority, 0, 10);
        u->metered = u->metered ? 1 : 0;
        u->hidden = u->hidden ? 1 : 0;
        if (u->last_channel > 14) u->last_channel = 0;
        if (u->last_rssi > 0) u->last_rssi = -90;
    }
    /* dedupe uplinks by SSID: later duplicates cleared */
    for (int i = 0; i < MAX_UPLINKS; i++) {
        if (!c->uplinks[i].ssid[0]) continue;
        for (int j = i + 1; j < MAX_UPLINKS; j++)
            if (strcmp(c->uplinks[i].ssid, c->uplinks[j].ssid) == 0)
                memset(&c->uplinks[j], 0, sizeof(c->uplinks[j]));
    }
    if (c->pin_index < -1 || c->pin_index >= MAX_UPLINKS ||
        (c->pin_index >= 0 && (!c->uplinks[c->pin_index].ssid[0] ||
                               !c->uplinks[c->pin_index].enabled)))
        c->pin_index = -1;
    for (int i = 0; i < MAX_RESERVATIONS; i++) {
        c->reservations[i].name[sizeof(c->reservations[i].name) - 1] = 0;
        if (!logic_mac_usable(c->reservations[i].mac) ||
            c->reservations[i].last_octet < 2 ||
            c->reservations[i].last_octet > 254)
            memset(&c->reservations[i], 0, sizeof(c->reservations[i]));
    }
    for (int i = 0; i < MAX_DENYLIST; i++) {
        if (!logic_mac_usable(c->denylist[i]))
            memset(c->denylist[i], 0, 6);
        for (int j = i + 1; j < MAX_DENYLIST; j++)
            if (memcmp(c->denylist[i], c->denylist[j], 6) == 0)
                memset(c->denylist[j], 0, 6);
    }
    /* v1.0.3: inconsistent old/partial config must reopen setup, never
       show login for a password that was never set. */
    {
        static const uint8_t zero[32] = {0};
        bool hash_present = memcmp(c->admin_hash, zero, sizeof(zero)) != 0;
        if (!logic_setup_complete(c->configured != 0, hash_present,
                                  c->ap_password[0] != 0))
            c->configured = 0;
    }
}

/* CRC over the struct with crc treated as 0, computed in two segments
   (before the crc field, then 4 zero bytes / the tail) — no struct copy. */
static uint32_t config_crc(const app_config_t *c)
{
    static const uint8_t zero4[4] = {0};
    size_t off = offsetof(app_config_t, crc);
    uint32_t crc = logic_crc32_begin();
    crc = logic_crc32_update(crc, c, off);
    crc = logic_crc32_update(crc, zero4, sizeof(zero4));
    if (off + sizeof(uint32_t) < sizeof(*c))
        crc = logic_crc32_update(crc, (const uint8_t *)c + off + 4,
                                 sizeof(*c) - off - 4);
    return logic_crc32_final(crc);
}

static bool slot_valid(const app_config_t *c)
{
    /* v1.2.0 migration guard: future/unknown schema with valid CRC is
       PRESERVED (sanitize clamps every field), never wiped back to the
       setup wizard. Schema stays 1 on save (see save_locked_from), so
       settings survive OTA in both directions at this struct size.
       A future LARGER struct fails the exact-length check in read_slot
       and the other A/B slot is tried; load never overwrites slots. */
    if (c->magic != CFG_MAGIC) return false;
    return logic_schema_preserve(c->schema, config_crc(c) == c->crc);
}

static bool read_slot(nvs_handle_t h, const char *key, app_config_t *out)
{
    size_t len = sizeof(*out);
    if (nvs_get_blob(h, key, out, &len) != ESP_OK || len != sizeof(*out))
        return false;
    return slot_valid(out);
}

static bool save_locked_from(app_config_t *src, bool commit_to_g);

void config_load(void)
{
    ensure_mutex();
    config_lock();
    config_defaults(&g_cfg);
    nvs_handle_t h;
    if (nvs_open("repeater", NVS_READWRITE, &h) != ESP_OK) {
        ESP_LOGW(TAG, "no saved config, defaults (setup mode)");
        sanitize(&g_cfg);
        config_unlock();
        return;
    }
    bool va = read_slot(h, "cfg_a", &s_scratch);
    uint32_t seq_a = va ? s_scratch.seq : 0;
    if (va) memcpy(&g_cfg, &s_scratch, sizeof(g_cfg));
    bool vb = read_slot(h, "cfg_b", &s_scratch);
    if (vb && (!va || s_scratch.seq >= seq_a))
        memcpy(&g_cfg, &s_scratch, sizeof(g_cfg));
    if (!va && !vb)
        ESP_LOGW(TAG, "both config slots invalid, defaults (setup mode)");
    if (g_cfg.schema != 1)
        ESP_LOGW(TAG, "config schema %u preserved (CRC ok), fields clamped",
                 (unsigned)g_cfg.schema);
    sanitize(&g_cfg);
    /* v1.2.0 one-time migration (NVS marker "mig_v12", separate from the
       config blob so struct layout/CRC are unchanged): old defaults
       ht20_only=1 and country="01" capped speed/TX and would block
       auto-HT40 forever. Migrate them ONCE; after the marker exists an
       explicit user force-HT20 or country choice is respected.
       Order matters: migrated config is saved BEFORE the marker, so a
       power cut cannot strand old values behind a done-marker. */
    {
        uint8_t mig = 0;
        bool mig_done = nvs_get_u8(h, "mig_v12", &mig) == ESP_OK && mig;
        if (!mig_done) {
            bool changed = false;
            if ((va || vb) && g_cfg.ht20_only) { g_cfg.ht20_only = 0; changed = true; }
            if ((va || vb) && strcmp(g_cfg.country, "01") == 0) {
                strcpy(g_cfg.country, "PK"); changed = true;
            }
            bool saved = !changed || save_locked_from(&g_cfg, false);
            if (saved) {
                if (nvs_set_u8(h, "mig_v12", 1) == ESP_OK &&
                    nvs_commit(h) == ESP_OK)
                    ESP_LOGI(TAG, "v1.2.0 migration done (changed=%d)", changed);
                else
                    ESP_LOGW(TAG, "migration marker write FAILED, retry next boot");
            } else {
                ESP_LOGW(TAG, "migration save FAILED, retry next boot "
                              "(migrated values live this boot)");
            }
        }
    }
    nvs_close(h);
    if (va || vb)
        ESP_LOGI(TAG, "config loaded seq=%u configured=%d (0=setup wizard first)",
                 (unsigned)g_cfg.seq, g_cfg.configured);
    config_unlock();
}

/* Write src to the older A/B slot, verify by read-back into static
   scratch. If commit_to_g, g_cfg is swapped only after verified success. */
static bool save_locked_from(app_config_t *src, bool commit_to_g)
{
    sanitize(src);
    src->magic = CFG_MAGIC;
    src->schema = 1; /* v1.2.0: schema stays 1, settings preserved OTA */
    src->seq = commit_to_g ? g_cfg.seq + 1 : src->seq + 1;
    src->crc = config_crc(src);
    nvs_handle_t h;
    if (nvs_open("repeater", NVS_READWRITE, &h) != ESP_OK) return false;
    bool va = read_slot(h, "cfg_a", &s_scratch);
    uint32_t seq_a = va ? s_scratch.seq : 0;
    bool vb = read_slot(h, "cfg_b", &s_scratch);
    const char *target = "cfg_a";
    if (va && (!vb || seq_a >= s_scratch.seq)) target = "cfg_b";
    esp_err_t err = nvs_set_blob(h, target, src, sizeof(*src));
    if (err == ESP_OK) err = nvs_commit(h);
    bool verified = false;
    if (err == ESP_OK)
        verified = read_slot(h, target, &s_scratch) &&
                   s_scratch.seq == src->seq;
    nvs_close(h);
    if (err != ESP_OK || !verified) {
        ESP_LOGE(TAG, "config save failed/verify failed: %s",
                 esp_err_to_name(err));
        return false;
    }
    if (commit_to_g) memcpy(&g_cfg, src, sizeof(g_cfg));
    s_cfg_gen++;
    return true;
}

static bool config_save_locked(void)
{
    return save_locked_from(&g_cfg, false);
}

bool config_save(void)
{
    config_lock();
    bool ok = config_save_locked();
    config_unlock();
    return ok;
}

app_config_t *config_candidate_begin(void)
{
    config_lock();
    memcpy(&s_candidate, &g_cfg, sizeof(s_candidate));
    s_candidate_gen = s_cfg_gen;
    config_unlock();
    return &s_candidate;
}

bool config_candidate_commit(void)
{
    config_lock();
    if (s_cfg_gen != s_candidate_gen) {
        /* another save landed while editing: refuse rather than
           silently revert it; caller reports error, user retries */
        ESP_LOGW(TAG, "config candidate stale (gen %u != %u), refused",
                 (unsigned)s_candidate_gen, (unsigned)s_cfg_gen);
        config_unlock();
        return false;
    }
    bool ok = save_locked_from(&s_candidate, true);
    config_unlock();
    return ok;
}

/* Salted iterated SHA-256 (20k rounds). */
static void hash_password(const uint8_t salt[16], const char *pw, uint8_t out[32])
{
    sha256_ctx_t ctx;
    logic_sha256_init(&ctx);
    logic_sha256_update(&ctx, salt, 16);
    logic_sha256_update(&ctx, pw, strlen(pw));
    logic_sha256_final(&ctx, out);
    for (int i = 0; i < 20000; i++) {
        logic_sha256_init(&ctx);
        logic_sha256_update(&ctx, out, 32);
        logic_sha256_update(&ctx, salt, 16);
        logic_sha256_final(&ctx, out);
    }
}

bool config_set_admin_password_on(app_config_t *c, const char *pw)
{
    if (!c || !pw || strlen(pw) < 8 || strlen(pw) > 63) return false;
    if (logic_common_password(pw)) return false;
    uint8_t salt[16], hash[32];
    esp_fill_random(salt, sizeof(salt));
    hash_password(salt, pw, hash);
    memcpy(c->admin_salt, salt, sizeof(salt));
    memcpy(c->admin_hash, hash, sizeof(hash));
    return true;
}

bool config_set_admin_password(const char *pw)
{
    config_lock();
    bool ok = config_set_admin_password_on(&g_cfg, pw);
    config_unlock();
    return ok;
}

bool config_check_admin_password(const char *pw)
{
    if (!pw || strlen(pw) > 63) return false;
    uint8_t salt[16], want[32];
    config_lock();
    memcpy(salt, g_cfg.admin_salt, sizeof(salt));
    memcpy(want, g_cfg.admin_hash, sizeof(want));
    config_unlock();
    static const uint8_t zero[32] = {0};
    if (memcmp(want, zero, sizeof(want)) == 0) return false;
    uint8_t h[32];
    hash_password(salt, pw, h);
    uint8_t diff = 0;
    for (int i = 0; i < 32; i++) diff |= (uint8_t)(h[i] ^ want[i]);
    return diff == 0;
}

bool config_factory_erase(bool passwords_only)
{
    config_lock();
    if (passwords_only) {
        memcpy(&s_candidate, &g_cfg, sizeof(s_candidate));
        memset(s_candidate.admin_salt, 0, sizeof(s_candidate.admin_salt));
        memset(s_candidate.admin_hash, 0, sizeof(s_candidate.admin_hash));
        s_candidate.configured = 0; /* re-run wizard, keep uplinks/AP */
        bool ok = save_locked_from(&s_candidate, true);
        config_unlock();
        return ok;
    }
    /* Explicit factory erase only: namespace first, whole NVS if namespace
       cannot be opened (corrupt/full NVS recovery path). Verified: the
       config keys must be gone afterwards. */
    bool ok = false;
    nvs_handle_t h;
    if (nvs_open("repeater", NVS_READWRITE, &h) == ESP_OK) {
        ok = nvs_erase_all(h) == ESP_OK;
        if (ok) ok = nvs_commit(h) == ESP_OK;
        size_t len = 0;
        if (ok && nvs_get_blob(h, "cfg_a", NULL, &len) == ESP_OK) ok = false;
        if (ok && nvs_get_blob(h, "cfg_b", NULL, &len) == ESP_OK) ok = false;
        nvs_close(h);
    } else {
        ok = nvs_flash_erase() == ESP_OK;
        if (ok) ok = nvs_flash_init() == ESP_OK;
    }
    config_defaults(&g_cfg);
    sanitize(&g_cfg);
    config_unlock();
    if (!ok) ESP_LOGE(TAG, "factory erase NOT verified");
    return ok;
}
