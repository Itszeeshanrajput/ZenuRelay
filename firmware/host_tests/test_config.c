/* Host simulation of A/B config slot selection + corruption fuzz. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stddef.h>
#include "../main/app.h"
app_config_t g_cfg;
volatile bool g_safe_mode;
volatile uint32_t g_boot_ms;

static int passed = 0;
#define CHECK(c, n) do { if (!(c)) { printf("FAIL: %s\n", n); return 1; } passed++; } while (0)

static void seal(app_config_t *c)
{
    c->magic = 0x52505431u; c->schema = 1; c->crc = 0;
    c->crc = logic_crc32(c, sizeof(*c));
}
static uint32_t crc_two_segment(const app_config_t *c)
{
    static const uint8_t zero4[4] = {0};
    size_t off = offsetof(app_config_t, crc);
    uint32_t crc = logic_crc32_begin();
    crc = logic_crc32_update(crc, c, off);
    crc = logic_crc32_update(crc, zero4, 4);
    if (off + 4 < sizeof(*c))
        crc = logic_crc32_update(crc, (const uint8_t *)c + off + 4,
                                 sizeof(*c) - off - 4);
    return logic_crc32_final(crc);
}
static int valid(const app_config_t *c)
{
    if (c->magic != 0x52505431u || c->schema != 1) return 0;
    return crc_two_segment(c) == c->crc;
}
static const app_config_t *pick(const app_config_t *a, const app_config_t *b)
{
    int va = valid(a), vb = valid(b);
    if (va && vb) return a->seq >= b->seq ? a : b;
    if (va) return a;
    if (vb) return b;
    return NULL;
}

int main(void)
{
    app_config_t a, b;
    memset(&a, 0, sizeof(a)); memset(&b, 0, sizeof(b));
    a.seq = 5; strcpy(a.ap_ssid, "OldNet"); seal(&a);
    b.seq = 6; strcpy(b.ap_ssid, "NewNet"); seal(&b);
    CHECK(pick(&a, &b) == &b, "newest valid wins");

    /* power cut mid-write of B: partial garbage -> fall back to A */
    app_config_t b_partial = b;
    memset(((char *)&b_partial) + 100, 0xFF, 500);
    CHECK(pick(&a, &b_partial) == &a, "partial B falls back to A");

    /* both corrupt -> NULL (defaults/setup, never blank-open with old creds) */
    app_config_t x = a, y = b;
    x.crc ^= 1; y.magic = 0;
    CHECK(pick(&x, &y) == NULL, "both corrupt -> defaults");

    /* single-bit flip anywhere must invalidate (sampled) */
    srand(42);
    for (int trial = 0; trial < 3000; trial++) {
        app_config_t c = b;
        int byte = rand() % (int)sizeof(c);
        ((uint8_t *)&c)[byte] ^= (uint8_t)(1 << (rand() % 8));
        if (valid(&c)) { printf("FAIL: bitflip undetected byte %d\n", byte); return 1; }
        passed++;
    }
    /* truncated / zeroed slot */
    app_config_t z; memset(&z, 0, sizeof(z));
    CHECK(!valid(&z), "zeroed slot invalid");
    app_config_t ff; memset(&ff, 0xFF, sizeof(ff));
    CHECK(!valid(&ff), "erased-flash slot invalid");

    /* 12 uplinks full + Urdu/emoji SSID round-trip through blob */
    app_config_t full; memset(&full, 0, sizeof(full));
    for (int i = 0; i < MAX_UPLINKS; i++) {
        snprintf(full.uplinks[i].ssid, 33, "Net-%d-\xF0\x9F\x93\xB6", i);
        snprintf(full.uplinks[i].password, 65, "pw-%d-12345678", i);
        full.uplinks[i].enabled = 1;
    }
    full.seq = 99; seal(&full);
    CHECK(valid(&full), "12 uplinks + emoji SSID valid");
    CHECK(strstr(full.uplinks[11].ssid, "Net-11") != NULL, "12th uplink intact");

    /* v1.1.0: two-segment CRC must equal old copy-and-zero CRC so
       existing saved configs still validate after upgrade */
    {
        app_config_t t = full; uint32_t stored = t.crc; t.crc = 0;
        CHECK(logic_crc32(&t, sizeof(t)) == stored, "old crc format");
        CHECK(crc_two_segment(&full) == stored, "two-segment == old crc");
        printf("config struct size=%zu bytes\n", sizeof(app_config_t));
    }
    printf("ALL %d CHECKS PASSED\n", passed);
    return 0;
}
