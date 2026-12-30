/* Fuzz pure logic with random/extreme inputs under ASan/UBSan. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <limits.h>
#include "../main/app.h"
app_config_t g_cfg;
volatile bool g_safe_mode;
volatile uint32_t g_boot_ms;

int main(void)
{
    srand(20261229);
    for (int i = 0; i < 200000; i++) {
        int rssi = -120 + rand() % 100;
        int s = logic_score(rssi, rand() % 20, rand() % 20, rand() % 50,
                            rand() % 2000 - 100, rand() % 150 - 10,
                            rand() % 3 - 1, rand() % 30 - 5, rand() % 2,
                            rand() % 300 - 50);
        if (s < 0 || s > 100) { printf("FAIL score range %d\n", s); return 1; }
        (void)logic_should_switch(rand() % 140 - 20, rand() % 140 - 20,
                                  rand() % 2, rand() % 5 - 1, rand() % 5000 - 100,
                                  rand() % 2, rand() % 2);
        uint32_t b = logic_backoff_ms(rand() % 40 - 5, (uint32_t)rand());
        if (b > 300000) { printf("FAIL backoff %u\n", b); return 1; }
        int oct = logic_pick_subnet_octet(rand() % 600 - 100,
                                          (uint32_t)rand(), (uint32_t)rand());
        if (oct < 0 || oct > 255) { printf("FAIL octet %d\n", oct); return 1; }
    }
    /* validators on random bytes incl. invalid UTF-8, embedded lengths */
    for (int i = 0; i < 50000; i++) {
        char buf[80];
        int n = rand() % 79;
        for (int k = 0; k < n; k++) buf[k] = (char)(1 + rand() % 255);
        buf[n] = 0;
        (void)logic_valid_ssid(buf);
        (void)logic_valid_password(buf);
    }
    /* sha256 random chunking consistency */
    uint8_t data[5000];
    for (int i = 0; i < 5000; i++) data[i] = (uint8_t)rand();
    uint8_t a[32], b[32];
    logic_sha256(data, sizeof(data), a);
    sha256_ctx_t c;
    logic_sha256_init(&c);
    int off = 0;
    while (off < 5000) {
        int n = 1 + rand() % 300;
        if (off + n > 5000) n = 5000 - off;
        logic_sha256_update(&c, data + off, n);
        off += n;
    }
    logic_sha256_final(&c, b);
    if (memcmp(a, b, 32) != 0) { printf("FAIL sha chunking\n"); return 1; }
    /* crc random */
    for (int i = 0; i < 10000; i++) (void)logic_crc32(data, rand() % 5000);
    for (int i = 0; i < 20000; i++) {
        char v[32]; snprintf(v, sizeof(v), "%d.%d.%d", rand()%5, rand()%20, rand()%20);
        (void)logic_version_at_least(v, "1.0.0");
        (void)logic_ap_ip_host_order(rand()%600-100);
    }
    printf("FUZZ OK (270k+ cases)\n");
    return 0;
}
