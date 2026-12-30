#include <stdio.h>
#include <assert.h>
#include <string.h>
#include "../main/app.h"

/* stubs for symbols app.h declares but logic tests don't use */
app_config_t g_cfg;
volatile bool g_safe_mode;
volatile uint32_t g_boot_ms;

static int passed = 0;
#define CHECK(cond, name) do { if (!(cond)) { printf("FAIL: %s\n", name); return 1; } passed++; } while (0)

int main(void)
{
    /* CRC known vector */
    CHECK(logic_crc32("123456789", 9) == 0xCBF43926u, "crc32 vector");
    CHECK(logic_crc32("", 0) == 0, "crc32 empty");

    /* scoring monotonic in RSSI */
    int s_strong = logic_score(-50, 6, 6, 1, 8, 0, 1, 5, 0, 90);
    int s_mid    = logic_score(-70, 6, 6, 1, 8, 0, 1, 5, 0, 90);
    int s_weak   = logic_score(-84, 6, 6, 1, 8, 0, 1, 5, 0, 90);
    CHECK(s_strong > s_mid && s_mid > s_weak, "score rssi monotonic");
    CHECK(s_strong >= 80, "strong score high (v1.3.0 scale)");
    CHECK(logic_score(-95, 6, 6, 0, 5, 0, 1, 10, 0, 100) == 0, "dead rssi zero");
    /* same channel bonus */
    CHECK(logic_score(-65, 6, 6, 2, -1, -1, -1, 5, 0, 80) >
          logic_score(-65, 1, 6, 2, -1, -1, -1, 5, 0, 80), "same channel bonus");
    /* metered penalty */
    CHECK(logic_score(-60, 6, 6, 1, 10, 0, 1, 5, 1, 90) <
          logic_score(-60, 6, 6, 1, 10, 0, 1, 5, 0, 90), "metered penalty");
    /* loss hurts */
    CHECK(logic_score(-60, 6, 6, 1, 10, 40, 1, 5, 0, 90) <
          logic_score(-60, 6, 6, 1, 10, 0, 1, 5, 0, 90), "loss penalty");
    /* score bounds fuzz */
    for (int rssi = -100; rssi <= -30; rssi += 3)
        for (int loss = -1; loss <= 100; loss += 17) {
            int s = logic_score(rssi, 3, 6, 20, 9999, loss, -1, 99, 1, 999);
            CHECK(s >= 0 && s <= 100, "score bounded");
        }

    /* switching rules */
    CHECK(!logic_should_switch(90, 100, true, 1, 9999, false, false), "good-enough no switch");
    CHECK(logic_should_switch(40, 80, true, 1, 9999, false, false), "clear better switches");
    CHECK(!logic_should_switch(40, 44, false, 1, 9999, false, false), "channel-change margin (v1.5.1 margin 5)");
    CHECK(!logic_should_switch(40, 80, true, 1, 10, false, false), "dwell blocks");
    CHECK(logic_should_switch(40, 80, true, 1, 10, true, false), "emergency bypasses dwell");
    CHECK(!logic_should_switch(60, 95, true, 1, 9999, false, true), "busy traffic defers");
    CHECK(logic_should_switch(30, 95, true, 1, 9999, false, true), "busy but bad current switches");
    CHECK(!logic_should_switch(0, 0, true, 1, 9999, true, false), "emergency needs candidate");
    /* flapping simulation: two equal uplinks must not ping-pong */
    int cur = 70, cand = 72, switches = 0;
    for (int t = 0; t < 3600; t += 30) {
        if (logic_should_switch(cur, cand, false, 1, t, false, false)) { switches++; int tmp = cur; cur = cand; cand = tmp; }
    }
    CHECK(switches == 0, "equal uplinks no flap");

    /* backoff bounded + growing */
    uint32_t prev_max = 0;
    for (int a = 0; a < 12; a++) {
        uint32_t b = logic_backoff_ms(a, 12345);
        CHECK(b >= 500 && b <= 300000, "backoff bounded");
        if (a < 8) CHECK(b >= prev_max / 2, "backoff grows-ish");
        prev_max = b;
    }

    /* subnet conflict */
    uint32_t ap8 = (192u<<24)|(168u<<16)|(8u<<8)|1u;
    uint32_t sta8 = (192u<<24)|(168u<<16)|(8u<<8)|50u;
    uint32_t sta1 = (192u<<24)|(168u<<16)|(1u<<8)|50u;
    uint32_t mask24 = 0xFFFFFF00u;
    CHECK(logic_subnet_conflict(ap8, sta8, mask24), "conflict detected");
    CHECK(!logic_subnet_conflict(ap8, sta1, mask24), "no conflict");
    CHECK(logic_pick_subnet_octet(8, sta8, mask24) != 8, "pick avoids conflict");
    CHECK(logic_pick_subnet_octet(8, sta1, mask24) == 8, "pick keeps preferred");
    CHECK(logic_pick_subnet_octet(0, 0, 0) == 0, "pick keeps 10.77 fallback net");
    CHECK(logic_ap_ip_host_order(0) == ((10u<<24)|(77u<<16)|1u), "ap ip 10.77");
    /* portal gate v1.0.2: setup open, configured client-IP-in-AP-subnet */
    {
        uint32_t ap = (192u<<24)|(168u<<16)|(8u<<8)|1u;
        uint32_t client = (192u<<24)|(168u<<16)|(8u<<8)|2u;
        uint32_t upstream = (192u<<24)|(168u<<16)|(1u<<8)|9u;
        uint32_t ap4 = (192u<<24)|(168u<<16)|(4u<<8)|1u;
        uint32_t client4 = (192u<<24)|(168u<<16)|(4u<<8)|2u;
        uint32_t linklocal = (169u<<24)|(254u<<16)|(1u<<8)|5u;
        /* setup/unconfigured: ANY peer allowed, even unknown/link-local */
        CHECK(logic_portal_allowed(false,false,client,ap,ap), "setup AP client");
        CHECK(logic_portal_allowed(false,false,upstream,ap,ap), "setup any peer");
        CHECK(logic_portal_allowed(false,false,linklocal,ap,ap), "setup link-local no-DHCP");
        CHECK(logic_portal_allowed(false,false,0,0,0), "setup unknown peer no AP IP");
        CHECK(logic_portal_allowed(false,false,client4,ap4,ap), "setup default subnet");
        /* configured: AP subnet only */
        CHECK(logic_portal_allowed(true,false,client,ap,ap), "configured AP client");
        CHECK(logic_portal_allowed(true,false,client4,ap4,ap), "configured actual-AP subnet");
        CHECK(logic_portal_allowed(true,false,client,ap4,ap), "configured config subnet");
        CHECK(logic_portal_allowed(true,false,upstream,ap,ap), "v1.1.1 no gate: upstream peer allowed (login protects)");
        CHECK(logic_portal_allowed(true,false,ap,ap,ap), "v1.1.1 no gate: self allowed");
        CHECK(logic_portal_allowed(true,false,0,ap,ap), "v1.1.1 no gate: unknown peer allowed");
        CHECK(logic_portal_allowed(true,false,linklocal,ap,ap), "v1.1.1 no gate: link-local allowed");
        CHECK(logic_portal_allowed(true,true,upstream,ap,ap), "uplink opt-in allowed");
        CHECK(logic_portal_allowed(true,false,0x7F000001u,ap,ap), "loopback probe");
    }
    /* v1.0.3 setup-complete: fresh/old/partial config -> setup, never login */
    CHECK(!logic_setup_complete(false,false,false), "fresh board setup");
    CHECK(!logic_setup_complete(true,false,true), "old flag no admin hash setup");
    CHECK(!logic_setup_complete(true,true,false), "old flag no ap password setup");
    CHECK(!logic_setup_complete(false,true,true), "passwords but flag off setup");
    CHECK(logic_setup_complete(true,true,true), "complete config login ok");
    CHECK(logic_ap_ip_host_order(255) == ((172u<<24)|(31u<<16)|1u), "ap ip 172.31");
    uint32_t sta16 = (192u<<24)|(168u<<16)|(1u<<8)|50u;
    CHECK(logic_pick_subnet_octet(8, sta16, 0xFFFF0000u) == 0, "192.168/16 conflict falls back to 10.77");
    CHECK(logic_pick_subnet_octet(8, sta16, 0xFFFF0000u) == 0, "fallback deterministic");
    CHECK(logic_version_at_least("1.0.0", "1.0.0"), "version equal ok");
    CHECK(logic_version_at_least("v1.0.1", "1.0.0"), "version newer ok");
    CHECK(logic_version_at_least("2.0", "1.9.9"), "version major newer");
    CHECK(!logic_version_at_least("0.9.9", "1.0.0"), "version downgrade rejected");
    CHECK(!logic_version_at_least("unknown", "1.0.0"), "version unknown rejected");
    CHECK(!logic_version_at_least("1", "1.1.1"), "bare 1 (old IDF default) rejected vs 1.1.1");
    CHECK(logic_version_at_least("1.1.3", "1.1.1"), "OTA 1.1.1 -> 1.1.3 accepted");
    CHECK(logic_version_at_least("1.1.3", "1.1.3"), "same version reinstall accepted");
    CHECK(!logic_version_at_least("1.1.2", "1.1.3"), "downgrade 1.1.3 -> 1.1.2 rejected");
    CHECK(logic_version_at_least("1.1.10", "1.1.9"), "numeric not string compare 10>9");
    CHECK(logic_version_at_least("v1.2", "1.1.9"), "v-prefix two-part accepted");

    /* validation: Urdu/emoji SSID bytes, max lengths */
    CHECK(logic_valid_ssid("HomeWiFi"), "ssid ok");
    CHECK(logic_valid_ssid("\xD9\x85\xDB\x8C\xD8\xB1\xD8\xA7 WiFi"), "urdu ssid ok");
    CHECK(!logic_valid_ssid(""), "ssid empty rejected");
    char long33[34]; memset(long33, 'A', 33); long33[33] = 0;
    CHECK(!logic_valid_ssid(long33), "ssid 33 rejected");
    char long32[33]; memset(long32, 'A', 32); long32[32] = 0;
    CHECK(logic_valid_ssid(long32), "ssid 32 ok");
    CHECK(logic_valid_password(""), "open password ok");
    CHECK(!logic_valid_password("short"), "short password rejected");
    CHECK(logic_valid_password("12345678"), "8 char password ok");
    char pw64[65]; memset(pw64, 'x', 64); pw64[64] = 0;
    CHECK(!logic_valid_password(pw64), "64 char password rejected");

    /* v1.1.0: incremental CRC == one-shot, two-segment config CRC */
    {
        uint32_t c = logic_crc32_begin();
        c = logic_crc32_update(c, "1234", 4);
        c = logic_crc32_update(c, "56789", 5);
        CHECK(logic_crc32_final(c) == 0xCBF43926u, "crc incremental");
    }
    CHECK(logic_country_supported("01"), "country 01");
    CHECK(logic_country_supported("PK"), "country PK");
    CHECK(!logic_country_supported("ZZ"), "country ZZ rejected");
    CHECK(!logic_country_supported("P"), "country short rejected");
    CHECK(!logic_country_supported(NULL), "country null rejected");
    CHECK(logic_common_password("password123"), "common pw rejected");
    CHECK(logic_common_password("Password"), "common pw case-insensitive");
    CHECK(!logic_common_password("mY-r4ndom-phrase!"), "strong pw ok");
    {
        uint8_t good[6] = {0x02,1,2,3,4,5};
        uint8_t zero[6] = {0};
        uint8_t bcast[6] = {0xFF,0xFF,0xFF,0xFF,0xFF,0xFF};
        uint8_t mcast[6] = {0x01,0,0x5E,0,0,1};
        CHECK(logic_mac_usable(good), "mac usable");
        CHECK(!logic_mac_usable(zero), "mac zero rejected");
        CHECK(!logic_mac_usable(bcast), "mac broadcast rejected");
        CHECK(!logic_mac_usable(mcast), "mac multicast rejected");
    }
    CHECK(logic_terminal_disconnect(202), "auth fail terminal");
    CHECK(logic_terminal_disconnect(15), "handshake terminal");
    CHECK(!logic_terminal_disconnect(200), "beacon timeout not terminal");
    CHECK(!logic_terminal_disconnect(0), "reason 0 not terminal");
    CHECK(logic_utf8_seq_len((const unsigned char *)"A") == 1, "utf8 ascii");
    CHECK(logic_utf8_seq_len((const unsigned char *)"\xD9\x85") == 2, "utf8 urdu");
    CHECK(logic_utf8_seq_len((const unsigned char *)"\xF0\x9F\x93\xB6") == 4, "utf8 emoji");
    CHECK(logic_utf8_seq_len((const unsigned char *)"\xFF\xFE") == 0, "utf8 invalid rejected");
    CHECK(logic_utf8_seq_len((const unsigned char *)"\xC0\x80") == 0, "utf8 overlong rejected");
    CHECK(logic_utf8_seq_len((const unsigned char *)"\xED\xA0\x80") == 0, "utf8 surrogate rejected");

    /* ---- v1.2.0 (RESEARCH-v2): only functions existing in logic.c/app.h.
       Degraded/congestion helpers may land in parallel; do NOT reference
       them here until declared in app.h, or host build breaks mid-flight. */
    /* OTA gate for this release: 1.2.0 over 1.1.3, no downgrade back */
    CHECK(logic_version_at_least("1.2.0", "1.1.3"), "v1.2.0 OTA over 1.1.3");
    CHECK(logic_version_at_least("1.2.0", "1.2.0"), "v1.2.0 reinstall ok");
    CHECK(!logic_version_at_least("1.1.3", "1.2.0"), "downgrade to 1.1.3 rejected");
    CHECK(!logic_version_at_least("1.1.9", "1.2.0"), "1.1.9 < 1.2.0 numeric");
    CHECK(logic_version_at_least("1.2.0-rc1", "1.1.3"), "version suffix tolerated");
    CHECK(!logic_version_at_least("", "1.2.0"), "empty version rejected");
    CHECK(!logic_version_at_least(NULL, "1.2.0"), "null version rejected");
    CHECK(!logic_version_at_least("1.2.0", NULL), "null current rejected");
    /* Degraded-uplink basis (RESEARCH-v2 #4: score<75 or RSSI<-75):
       a measured -80 dBm uplink must score below the 75 good-enough
       line so a switch is even considered; -55 must stay protected. */
    CHECK(logic_score(-80, 6, 6, 1, 8, 0, 1, 5, 0, 90) < 75,
          "degraded -80dBm below good-enough 75");
    CHECK(logic_score(-75, 6, 6, 1, 8, 0, 1, 5, 0, 90) < 75,
          "degraded -75dBm below good-enough 75");
    CHECK(logic_score(-55, 6, 6, 1, 8, 0, 1, 5, 0, 90) >= 80,
          "healthy -55dBm stays protected (v1.3.0 scale)");
    CHECK(!logic_should_switch(90, 100, false, 1, 99999, false, false),
          "healthy uplink never left for candidate (diff channel)");
    /* Congestion basis (RESEARCH-v2 #7): more neighbours on the
       candidate channel strictly lowers its score until the cap. */
    for (int n = 0; n < 10; n += 2)
        CHECK(logic_score(-60, 6, 6, n, -1, -1, -1, 5, 0, 80) >
              logic_score(-60, 6, 6, n + 2, -1, -1, -1, 5, 0, 80),
              "congestion neighbours lower score");
    CHECK(logic_score(-60, 6, 6, 10, -1, -1, -1, 5, 0, 80) ==
          logic_score(-60, 6, 6, 50, -1, -1, -1, 5, 0, 80),
          "congestion penalty capped");
    CHECK(logic_score(-60, 6, 6, -5, -1, -1, -1, 5, 0, 80) ==
          logic_score(-60, 6, 6, 0, -1, -1, -1, 5, 0, 80),
          "negative neighbours clamped");
    /* Fast-failover basis (RESEARCH-v2 #3): emergency switch needs any
       live candidate, bypasses dwell/busy, but never a dead one. */
    CHECK(logic_should_switch(70, 10, false, 1, 0, true, true),
          "emergency bypasses dwell+busy+margin");
    CHECK(!logic_should_switch(70, 0, false, 1, 0, true, false),
          "emergency still needs live candidate");
    CHECK(!logic_should_switch(70, -5, true, 1, 0, true, false),
          "emergency rejects negative candidate");
    /* clamp + backoff extremes used by TX/buffer/failover tuning */
    CHECK(logic_clamp_int(-5, 0, 10) == 0 && logic_clamp_int(99, 0, 10) == 10
          && logic_clamp_int(5, 0, 10) == 5, "clamp bounds");
    CHECK(logic_backoff_ms(-3, 7) >= 500, "backoff negative attempt clamped");
    CHECK(logic_backoff_ms(100, 7) <= 300000, "backoff huge attempt capped");
    /* SHA-256 known vectors (OTA/admin hashing) */
    {
        uint8_t out[32];
        static const uint8_t abc[32] = {
            0xba,0x78,0x16,0xbf,0x8f,0x01,0xcf,0xea,0x41,0x41,0x40,0xde,
            0x5d,0xae,0x22,0x23,0xb0,0x03,0x61,0xa3,0x96,0x17,0x7a,0x9c,
            0xb4,0x10,0xff,0x61,0xf2,0x00,0x15,0xad };
        logic_sha256("abc", 3, out);
        CHECK(memcmp(out, abc, 32) == 0, "sha256 abc vector");
        logic_sha256("", 0, out);
        CHECK(out[0] == 0xe3 && out[1] == 0xb0 && out[31] == 0x55,
              "sha256 empty vector");
    }
    CHECK(!logic_country_supported("pk"), "country lowercase rejected");
    CHECK(logic_common_password(NULL), "null password treated common/unsafe");
    CHECK(!logic_valid_ssid(NULL) && !logic_valid_password(NULL),
          "null ssid/password rejected");
    CHECK(logic_utf8_seq_len(NULL) == 0, "utf8 null rejected");

    /* ---- v1.3.0 auto-best: far-fast beats near-slow ---- */
    {
        /* User case: near WiFi strong signal but measured slow,
           far WiFi weak signal but measured fast. Same latency and
           reliability, so measured throughput must decide. */
        uplink_hist_t near_h, far_h;
        logic_hist_init(&near_h, 0, 0);
        near_h.net_rtt_ewma_ms = 35;
        near_h.throughput_kbps_ewma = 1500;
        near_h.tp_saturated = true; /* measured slow under demand */
        near_h.success_pct_ewma = 95;
        near_h.samples = 50;
        far_h = near_h;
        far_h.net_rtt_ewma_ms = 30;
        far_h.throughput_kbps_ewma = 10000;
        logic_score_input_t near_in = {
            .rssi = -48, .channel = 6, .current_channel = 6,
            .neighbours = 1, .internet_ok = 1, .priority = 5,
            .metered = 0, .hist = &near_h };
        logic_score_input_t far_in = {
            .rssi = -76, .channel = 11, .current_channel = 6,
            .neighbours = 2, .internet_ok = 1, .priority = 5,
            .metered = 0, .hist = &far_h };
        logic_score_parts_t near_p, far_p;
        int near_s = logic_score_ex(&near_in, &near_p);
        int far_s = logic_score_ex(&far_in, &far_p);
        CHECK(far_p.signal < near_p.signal, "far signal weaker");
        CHECK(far_p.throughput >= near_p.throughput + 11,
              "far proven ~6x faster throughput points");
        CHECK(far_s > near_s, "far-fast beats near-slow total score");
        CHECK(far_p.signal + far_p.channel + far_p.latency +
              far_p.throughput + far_p.reliability + far_p.internet +
              far_p.priority - far_p.metered_penalty == far_s,
              "score parts sum to total");
        /* Proven-faster: switch despite diff channel + good-enough,
           but dwell and busy-traffic still protect against flap. */
        CHECK(logic_should_switch_ex(&near_p, &far_p, false, 1, 300,
                                     false, false),
              "switch near-slow -> far-fast after dwell");
        CHECK(!logic_should_switch_ex(&near_p, &far_p, false, 1, 299,
                                      false, false),
              "dwell blocks instant far-fast switch");
        CHECK(!logic_should_switch_ex(&near_p, &far_p, false, 1, 9999,
                                      false, true),
              "busy low-rate traffic defers far-fast switch");
        CHECK(!logic_should_switch_ex(&far_p, &near_p, false, 1, 9999,
                                      false, false),
              "never switch back far-fast -> near-slow");
        /* Flap simulation: proven-faster switch happens once, then
           the reverse can never trigger for an hour of evals. */
        {
            logic_score_parts_t cur = near_p, cand = far_p;
            int switches = 0, dwell = 300;
            for (int t = 0; t < 3600; t += 30) {
                if (logic_should_switch_ex(&cur, &cand, false, 1, dwell,
                                           false, false)) {
                    switches++;
                    logic_score_parts_t tmp = cur; cur = cand; cand = tmp;
                    dwell = 0;
                } else dwell += 30;
            }
            CHECK(switches == 1, "far-fast switch once, no flap back");
        }
        /* Equal-ish measured uplinks oscillating +-2: no ping-pong. */
        {
            logic_score_parts_t a = { .total = 70, .throughput = 15 };
            logic_score_parts_t b = { .total = 72, .throughput = 16 };
            int switches = 0, dwell = 9999;
            for (int t = 0; t < 3600; t += 30) {
                if (logic_should_switch_ex(&a, &b, false, 1, dwell,
                                           false, false)) {
                    switches++;
                    logic_score_parts_t tmp = a; a = b; b = tmp;
                    dwell = 0;
                } else dwell += 30;
            }
            CHECK(switches == 0, "similar measured uplinks no flap");
        }
        /* Unknown far candidate cannot win on score alone (no
           history yet): exploration is the bounded way it earns it,
           only while current is proven slow. */
        uplink_hist_t unk_h;
        logic_hist_init(&unk_h, 0, 0);
        far_in.hist = &unk_h;
        far_in.internet_ok = -1;
        CHECK(logic_score_ex(&far_in, NULL) < near_s,
              "unmeasured far candidate does not win on signal");
        CHECK(logic_should_explore(near_s, 1500, 35, -76, false, 1,
                                   300, false),
              "explore unknown when current proven slow");
        CHECK(!logic_should_explore(near_s, 1500, 35, -76, true, 1,
                                    300, false),
              "no explore of already-measured candidate");
        CHECK(!logic_should_explore(far_s, 10000, 30, -76, false, 1,
                                    9999, false),
              "no explore while current proven fast");
        CHECK(!logic_should_explore(near_s, 1500, 35, -90, false, 1,
                                    9999, false),
              "no explore of too-weak candidate");
        CHECK(!logic_should_explore(near_s, 1500, 35, -76, false, 1,
                                    10, false),
              "explore dwell blocks");
        /* Degraded = measured slow even at strong RSSI; far-fast at
           -76 dBm is NOT degraded. This drives the rescan. */
        CHECK(!logic_degraded_ex(near_s, -48, 35, 1500, 95),
              "v1.6.2 low observed tp = demand, not degraded");
        {
            logic_degraded_input_t din = { .score = near_s, .rssi = -48,
                .net_rtt_ewma_ms = 35, .throughput_kbps_ewma = 1500,
                .success_pct = 95, .samples = 50, .tp_saturated = true };
            CHECK(logic_degraded_eval(&din) == LOGIC_DEG_TP_SAT,
                  "v1.6.2 saturated low tp degraded, reason named");
            din.tp_saturated = false;
            CHECK(logic_degraded_eval(&din) == 0,
                  "v1.6.2 unsaturated 1500kbps not degraded");
            din.throughput_kbps_ewma = 555; din.score = 64;
            CHECK(logic_degraded_eval(&din) == 0,
                  "v1.6.2 board case score64/555kbps not degraded");
        }
        CHECK(!logic_degraded_ex(far_s, -76, 30, 10000, 95),
              "far-fast not degraded despite weak signal");
        CHECK(logic_degraded_ex(80, -50, 250, 10000, 95),
              "high measured RTT degraded");
        CHECK(!logic_degraded_ex(80, -50, 30, 10000, 60),
              "v1.6.2 seed-only success cannot degrade (wrapper)");
        {
            logic_degraded_input_t din = { .score = 80, .rssi = -50,
                .net_rtt_ewma_ms = 30, .throughput_kbps_ewma = 10000,
                .success_pct = 61, .samples = 5 };
            CHECK(logic_degraded_eval(&din) == 0,
                  "v1.6.2 success61 samples<6 not degraded");
            din.samples = 6;
            CHECK(logic_degraded_eval(&din) == LOGIC_DEG_SUCCESS,
                  "v1.6.2 success61 samples>=6 degraded named");
        }
        CHECK(logic_saturation_proof(200, 10, 250, 50) &&
              !logic_saturation_proof(200, 9, 250, 50) &&
              !logic_saturation_proof(50, 60, 250, 50) &&
              !logic_saturation_proof(200, 60, 100, 50),
              "v1.6.2 saturation proof needs rate+time+RTT rise");
        CHECK(!logic_degraded(77, -76), "legacy degraded: -76 fast ok");
        CHECK(logic_degraded(60, -50), "legacy degraded: low score");
    }
    /* EWMA history mechanics */
    {
        uplink_hist_t h;
        logic_hist_init(&h, 90, 10);
        CHECK(h.success_pct_ewma == 90 && h.samples == 8,
              "hist seed from persisted ok/fail");
        logic_hist_init(&h, 1, 0);
        CHECK(h.success_pct_ewma == 62, "hist seed shrunk to neutral");
        logic_hist_init(&h, 0, 0);
        CHECK(h.success_pct_ewma == -1 && h.net_rtt_ewma_ms == -1 &&
              h.throughput_kbps_ewma == 0, "hist unknown defaults");
        logic_hist_probe(&h, true, 40, 5);
        CHECK(h.success_pct_ewma == 85 && h.net_rtt_ewma_ms == 40 &&
              h.gw_rtt_ewma_ms == 5 && h.samples == 1,
              "hist first probe");
        logic_hist_probe(&h, false, -1, -1);
        CHECK(h.success_pct_ewma == 64, "hist failure EWMA drops");
        logic_hist_throughput(&h, 100);
        CHECK(h.throughput_kbps_ewma == 0,
              "idle throughput sample ignored");
        logic_hist_throughput(&h, 10000);
        CHECK(h.throughput_kbps_ewma == 10000, "throughput first sample");
        logic_hist_throughput(&h, 2000);
        CHECK(h.throughput_kbps_ewma == 9500,
              "throughput falls slow (demand != capacity)");
        logic_hist_throughput(&h, 20000);
        CHECK(h.throughput_kbps_ewma == 14750,
              "throughput rises fast (lower bound)");
        logic_hist_disconnect(&h);
        CHECK(h.disconnects == 1 && h.success_pct_ewma == 64,
              "v1.6.2 disconnect counter only, no x3/4 double-count");
        /* Age decay */
        uplink_hist_t old, dec;
        logic_hist_init(&old, 0, 0);
        old.success_pct_ewma = 100;
        old.throughput_kbps_ewma = 16384;
        old.net_rtt_ewma_ms = 30;
        old.disconnects = 4;
        logic_hist_decayed(&old, 21600, &dec);
        CHECK(dec.success_pct_ewma == 80 && dec.disconnects == 2 &&
              dec.throughput_kbps_ewma == 16384,
              "decay 6h success/disconnect half-life");
        logic_hist_decayed(&old, 90000, &dec);
        CHECK(dec.success_pct_ewma == 62 &&
              dec.throughput_kbps_ewma == 4096 &&
              dec.net_rtt_ewma_ms == -1 && dec.disconnects == 0,
              "decay >24h RTT forgotten, speed halved twice");
        logic_hist_decayed(NULL, 0, &dec);
        CHECK(dec.success_pct_ewma == -1, "decay null hist safe");
    }
    /* Points tables: neutrals + monotonic */
    CHECK(logic_latency_points(-1) == 12, "latency unknown neutral");
    CHECK(logic_latency_points(10) == 24 && logic_latency_points(700) == 0,
          "latency points ends");
    CHECK(logic_throughput_points(0) == 11, "throughput unknown neutral");
    CHECK(logic_throughput_points(512) == 5 &&
          logic_throughput_points(32768) == 28, "throughput points ends");
    {
        uplink_hist_t h; logic_hist_init(&h, 0, 0);
        h.throughput_kbps_ewma = 555; h.success_pct_ewma = 95;
        logic_score_input_t in = { .rssi = -63, .channel = 6,
            .current_channel = 6, .neighbours = 2, .internet_ok = 1,
            .priority = 5, .hist = &h };
        logic_score_parts_t parts;
        logic_score_ex(&in, &parts);
        CHECK(parts.throughput == 11,
              "v1.6.2 tp555 unsaturated floored at unknown 11");
        h.tp_saturated = true;
        logic_score_ex(&in, &parts);
        CHECK(parts.throughput < 11,
              "v1.6.2 tp555 saturated scores low");
        logic_hist_throughput_at(&h, 10000, 123456, false);
        CHECK(h.tp_updated_ms == 123456 && !h.tp_saturated,
              "v1.6.2 tp expiry clock + fast sample clears saturation");
    }
    for (int ms = 0; ms < 700; ms += 37)
        CHECK(logic_latency_points(ms) >= logic_latency_points(ms + 37),
              "latency points monotonic");
    for (uint32_t k = 128; k < 32768; k = k * 3 / 2 + 1)
        CHECK(logic_throughput_points(k) <=
              logic_throughput_points(k * 3 / 2 + 1),
              "throughput points monotonic");
    /* score_ex bounds fuzz incl. hostile history */
    for (int rssi = -100; rssi <= -30; rssi += 7) {
        uplink_hist_t h;
        logic_hist_init(&h, 0, 0);
        h.net_rtt_ewma_ms = rssi * -37;
        h.throughput_kbps_ewma = (uint32_t)(rssi * -977);
        h.success_pct_ewma = rssi + 160;
        h.disconnects = 999;
        logic_score_input_t in = {
            .rssi = rssi, .channel = 3, .current_channel = 6,
            .neighbours = 99, .internet_ok = -1, .priority = 99,
            .metered = 1, .hist = &h };
        logic_score_parts_t p;
        int s = logic_score_ex(&in, &p);
        CHECK(s >= 0 && s <= 100 && p.total == s, "score_ex bounded");
    }
    CHECK(logic_score_ex(NULL, NULL) == 0, "score_ex null safe");


    /* v1.3.1 log replay 2026-12-29: UplinkB -74 HT20 score52,
       UplinkA -63..-68 HT40 but uplink_lost, switches 10-20 s,
       explore at boot+6 s, dns_ok=no while internet_ok=yes. */
    CHECK(logic_min_dwell_s(1) == 300 && logic_min_dwell_s(2) == 300 &&
          logic_min_dwell_s(0) == 600, "min dwell 5min");
    CHECK(!logic_emergency_switch_allowed(15, 3), "log flap 15s/3s blocked");
    CHECK(!logic_emergency_switch_allowed(90, 10), "90s dwell 10s dead blocked");
    CHECK(logic_emergency_switch_allowed(90, 30), "truly dead 30s allowed");
    CHECK(logic_emergency_switch_allowed(300, 5), "after dwell 5s dead ok");
    CHECK(!logic_should_explore2(52, 0, 268, -63, false, 1, 6, false,
                                 1, 10, 12, 0), "no explore at boot+6s");
    CHECK(!logic_should_explore2(52, 0, 268, -63, false, 1, 400, false,
                                 1, 60, 900, 0),
          "no explore with client, degraded only 60s");
    CHECK(logic_should_explore2(52, 0, 268, -63, false, 1, 400, false,
                                1, 180, 900, 0),
          "explore after degraded 3min");
    CHECK(logic_should_explore2(52, 0, 268, -63, false, 1, 400, false,
                                0, 0, 900, 0), "explore idle no clients");
    CHECK(!logic_should_explore2(52, 0, 268, -63, false, 1, 400, false,
                                 0, 0, 900, 600), "trial cooldown 30min");
    CHECK(logic_failure_cooldown_s(1) == 60 &&
          logic_failure_cooldown_s(2) == 120 &&
          logic_failure_cooldown_s(99) == 1800, "cooldown escalates");
    CHECK(!logic_dns_failing(1) && !logic_dns_failing(2) &&
          logic_dns_failing(3), "dns false-negative needs 3 fails");
    { uint32_t m=0,b=0; /* v1.5.2 DNS never-none */
      logic_dns_effective(0,0,0xC0A81201u, 0xC0A80801u,&m,&b);
      CHECK(m==0xC0A81201u && b==m, "dns fallback gateway");
      logic_dns_effective(0x08080808u,0,0xC0A81201u, 0xC0A80801u,&m,&b);
      CHECK(m==0x08080808u && b==m, "dns upstream direct, backup=main");
      logic_dns_effective(0x08080808u,0x08080404u,0xC0A81201u, 0xC0A80801u,&m,&b);
      CHECK(m==0x08080808u && b==0x08080404u, "dns main+backup kept");
      logic_dns_effective(0,0,0, 0xC0A80801u,&m,&b);
      CHECK(m==0 && b==0, "dns none only with no gateway"); }
    CHECK(logic_smooth_score(-1, 52) == 52 &&
          logic_smooth_score(52, 90) == 61 &&
          logic_smooth_score(52, 10) == 42, "score smoothing");
    /* Replay: 10 min of 15 s fades must yield zero emergency switches */
    { int sw = 0;
      for (int t = 0; t < 600; t += 15)
          if (logic_emergency_switch_allowed(t, 3)) sw++;
      CHECK(sw == 0, "replay brief fades: no flap switches"); }

    /* v1.5.0 brownout ladder + switch budget */
    CHECK(logic_brownout_cap_qdbm(false, 23, 0) == 0, "clean boot no cap");
    CHECK(!logic_auto_ht40_allowed(false, -68, true), "HT40 off weak -68 v1.6.1");
    CHECK(!logic_auto_ht40_allowed(false, -50, true), "HT40 permanent off strong+clean v1.6.1");
    CHECK(!logic_auto_ht40_allowed(false, -73, true), "HT40 off at -73");
    CHECK(!logic_auto_ht40_allowed(true, -60, true), "HT40 user force HT20");
    CHECK(logic_brownout_cap_qdbm(true, 1, 0) == 64, "first brownout 16dBm");
    CHECK(logic_brownout_cap_qdbm(true, 3, 0) == 60, "repeat brownout 15dBm floor");
    CHECK(logic_brownout_cap_qdbm(true, 23, 0) == 60, "count23 brownout 15dBm floor v1.5.1");
    CHECK(logic_brownout_cap_qdbm(true, 23, 600) == 64, "ladder +1dBm/10min");
    CHECK(logic_brownout_cap_qdbm(true, 23, 999999) == 68, "ladder caps 17dBm");
    CHECK(logic_switch_budget_ok(2, false) && !logic_switch_budget_ok(3, false),
          "budget 3/hour");
    CHECK(logic_switch_budget_ok(9, true), "budget yields degraded sustained");
    /* v1.5.3 replay: UplinkA -64 score74 lat23 vs UplinkB -73 score64
       lat78; boot/stay on UplinkB. Boot ranking symmetric (both
       candidates, history seeded ok/fail) must pick UplinkA. */
    { uplink_hist_t hh, hn;
      logic_hist_init(&hh, 6, 0);   /* UplinkB ok6 fail0 */
      logic_hist_init(&hn, 2, 1);   /* UplinkA ok2 fail1 */
      logic_score_input_t ih = { .rssi=-73,.channel=4,.current_channel=0,
        .neighbours=2,.internet_ok=1,.priority=5,.metered=0,.hist=&hh };
      logic_score_input_t in2 = { .rssi=-64,.channel=9,.current_channel=0,
        .neighbours=2,.internet_ok=1,.priority=5,.metered=0,.hist=&hn };
      logic_score_parts_t ph, pn;
      int sh = logic_score_ex(&ih,&ph), sn = logic_score_ex(&in2,&pn);
      CHECK(sn > sh, "v1.5.3 boot score UplinkA > UplinkB");
      CHECK(logic_rank_better(sn,pn.throughput,-64,sh,ph.throughput,-73),
            "v1.5.3 boot rank picks UplinkA");
      CHECK(!logic_rank_better(sh,ph.throughput,-73,sn,pn.throughput,-64),
            "v1.5.3 boot rank rejects UplinkB over UplinkA");
      /* scan-miss fallback uses last_rssi: same ranking, no tie */
      CHECK(logic_rank_better(sn,11,-64,sh,11,-73) &&
            !logic_rank_better(10,0,-100,10,0,-64),
            "v1.5.3 tie never first-index/invisible wins"); }
    /* Clearly-better: breaks 300s dwell at boot+60s, even w/ client
       (busy=false); anti-flap gates intact. */
    CHECK(logic_clearly_better(64,-73,74,-64,60,60,false),
          "v1.5.3 +10/+9dB switches at 60s");
    CHECK(logic_clearly_better(64,-73,60,-64,60,60,false),
          "v1.5.3 +9dB comparable score switches");
    CHECK(!logic_clearly_better(64,-73,74,-64,10,60,false),
          "v1.5.3 dwell<45 blocked");
    CHECK(!logic_clearly_better(64,-73,74,-64,60,600,false),
          "v1.5.3 after boot window normal dwell");
    CHECK(logic_clearly_better(64,-73,74,-64,300,600,false),
          "v1.5.3 after dwell switches");
    CHECK(!logic_clearly_better(64,-73,74,-64,60,60,true),
          "v1.5.3 busy call protected");
    CHECK(logic_clearly_better(50,-80,60,-70,60,60,true),
          "v1.5.3 busy but bad current switches");
    CHECK(!logic_clearly_better(74,-64,64,-73,60,60,false),
          "v1.5.3 no flap back to weaker");
    CHECK(!logic_clearly_better(70,-70,79,-63,60,60,false),
          "v1.5.3 +9 score +7dB not clearly better");
    CHECK(!logic_clearly_better(85,-60,100,-50,60,60,false),
          "v1.5.3 good uplink never left");
    CHECK(!logic_clearly_better(64,-73,50,-60,60,60,false),
          "v1.5.3 strong-but-slow score floor");
    /* v1.5.4 replay: UplinkB -70 score74, UplinkA last -64 (+6 dB),
       boot_reeval scan no switch, next_scan 939 s. Weak current must
       re-eval every 3-4 min and the +6 dB candidate must trial. */
    CHECK(logic_reeval_interval_s(-67,false) == 0,
          "v1.5.4 strong current: no periodic re-eval");
    CHECK(logic_reeval_interval_s(-68,false) == 240 &&
          logic_reeval_interval_s(-70,false) == 240,
          "v1.5.4 weak -68..-70: re-eval 4 min even if score OK");
    CHECK(logic_reeval_interval_s(-78,false) == 180 &&
          logic_reeval_interval_s(-70,true) == 180,
          "v1.5.4 very weak/low-latency: re-eval 3 min");
    CHECK(logic_trial_decision(74,-70,70,-64,60,60,false,1,true,0,true)
              == LOGIC_TRIAL_OK,
          "v1.5.4 boot re-eval +6dB trials (evidence case)");
    CHECK(logic_trial_decision(74,-70,70,-64,60,600,false,1,true,0,true)
              == LOGIC_TRIAL_DWELL,
          "v1.5.4 marginal trial respects dwell after boot");
    CHECK(logic_trial_decision(74,-70,70,-64,300,600,false,1,true,0,true)
              == LOGIC_TRIAL_OK,
          "v1.5.4 marginal trial after dwell");
    CHECK(logic_trial_decision(74,-70,70,-64,300,600,false,0,true,0,true)
              == LOGIC_TRIAL_DWELL &&
          logic_trial_decision(74,-70,70,-64,600,900,false,0,true,0,true)
              == LOGIC_TRIAL_OK,
          "v1.5.4 stable sensitivity dwell 600");
    CHECK(logic_trial_decision(74,-70,70,-64,300,600,false,1,false,0,true)
              == LOGIC_TRIAL_BUDGET,
          "v1.5.4 marginal trial respects switch budget");
    CHECK(logic_trial_decision(74,-70,72,-62,300,600,false,1,false,0,true)
              == LOGIC_TRIAL_OK,
          "v1.5.4 clearly-better +8dB trial breaks budget");
    CHECK(logic_trial_decision(74,-70,72,-62,60,600,false,1,false,0,true)
              == LOGIC_TRIAL_DWELL,
          "v1.5.4 clearly-better still dwell>=300 after boot");
    CHECK(logic_trial_decision(74,-70,84,-64,300,600,false,1,false,0,true)
              == LOGIC_TRIAL_OK,
          "v1.5.4 clearly-better score+10 (with +6dB) breaks budget");
    CHECK(logic_trial_decision(74,-70,70,-64,30,30,false,1,true,0,true)
              == LOGIC_TRIAL_DWELL,
          "v1.5.4 45s dwell floor even at boot");
    CHECK(logic_trial_decision(74,-70,70,-66,300,600,false,1,true,0,true)
              == LOGIC_TRIAL_OK,
          "v1.6.1 weak+degraded +4dB trials");
    CHECK(logic_trial_decision(74,-70,70,-67,300,600,false,1,true,0,true)
              == LOGIC_TRIAL_NO_6DB,
          "v1.6.1 +3dB does not trial");
    CHECK(logic_trial_decision(74,-70,70,-64,300,600,false,1,true,0,false)
              == LOGIC_TRIAL_CUR_GOOD,
          "v1.6.1 weak but not degraded-measured: no trial");
    CHECK(logic_trial_decision(74,-60,80,-50,300,600,false,1,true,0,true)
              == LOGIC_TRIAL_CUR_GOOD &&
          logic_trial_decision(85,-70,90,-60,300,600,false,1,true,0,true)
              == LOGIC_TRIAL_CUR_GOOD,
          "v1.5.4 strong/good current never trialled away");
    CHECK(logic_trial_decision(74,-70,60,-60,300,600,false,1,true,0,true)
              == LOGIC_TRIAL_SCORE_FLOOR &&
          logic_trial_decision(60,-75,50,-65,300,600,false,1,true,0,true)
              == LOGIC_TRIAL_SCORE_FLOOR,
          "v1.5.4 strong-but-slow/dead candidate blocked");
    CHECK(logic_trial_decision(74,-70,70,-64,300,600,true,1,true,0,true)
              == LOGIC_TRIAL_BUSY,
          "v1.5.4 busy call/game protected");
    CHECK(logic_trial_decision(50,-80,60,-70,300,600,true,1,true,0,true)
              == LOGIC_TRIAL_OK,
          "v1.5.4 busy but bad current trials");
    CHECK(logic_trial_decision(74,-70,70,-64,300,600,false,1,true,900,true)
              == LOGIC_TRIAL_COOLDOWN,
          "v1.5.4 per-candidate trial cooldown anti-flap");
    /* Rollback verdict vs pre-trial baseline 74/-70 */
    CHECK(!logic_trial_worse(74,-70,72,-64,true),
          "v1.5.4 trial kept: -64 score72");
    CHECK(logic_trial_worse(74,-70,60,-64,true),
          "v1.5.4 rollback: score clearly worse");
    CHECK(logic_trial_worse(74,-70,70,-77,true),
          "v1.5.4 rollback: signal gain evaporated + score down");
    CHECK(!logic_trial_worse(74,-70,73,-71,true),
          "v1.5.4 trial kept: small dip is not worse (anti-flap)");
    CHECK(logic_trial_worse(74,-70,80,-60,false),
          "v1.5.4 rollback: internet unproven");

    /* v1.5.5 replay 2026-12-30: UplinkA -63/77 stay-good, client
       drop, one volatile dip, weaker UplinkB -70 must NOT switch. */
    CHECK(logic_weaker_blocked(-63,-70,0,-1),
          "v1.5.5 weaker candidate blocked (UplinkB -70 vs UplinkA -63)");
    CHECK(logic_weaker_blocked(-63,-78,11,90000),
          "v1.5.5 stale far-fast history does not unblock weaker");
    CHECK(!logic_weaker_blocked(-48,-76,8,600),
          "v1.5.5 fresh proven far-fast may trial");
    CHECK(!logic_weaker_blocked(-70,-64,0,-1),
          "v1.5.5 stronger candidate not blocked");
    CHECK(logic_trial_worse(77,-63,74,-78,true),
          "v1.5.5 trial verdict returns from weaker UplinkB");
    /* Client-path headline: board OK, phone dead. */
    {
        logic_client_path_input_t cp = {
            .ap_up=true,.dhcp_offer_ok=true,.nat_ok=true,
            .dns_offer_ok=true,.board_internet_ok=true,
            .lease_stale=true,.post_switch_window=true,
            .prev_available=true,.clients=1,.repair_stage=0 };
        cp.board_dns_ok=true;
        CHECK(logic_client_path_decision(&cp)==LOGIC_CP_OK,
              "v1.6.2 stale lease + healthy net/DNS: advisory, no repair");
        cp.repair_stage=1; cp.since_repair_s=45;
        CHECK(logic_client_path_decision(&cp)==LOGIC_CP_OK,
              "v1.6.2 soft evidence never escapes healthy uplink");
        cp.probe_fail_streak=3; cp.board_internet_ok=false;
        cp.board_dns_ok=false;
        CHECK(logic_client_path_decision(&cp)==LOGIC_CP_RETURN_PREV,
              "v1.6.2 corroborated probe streak>=3: escape");
        cp.pinned=true;
        CHECK(logic_client_path_decision(&cp)==LOGIC_CP_REPAIR,
              "v1.6.2 pinned corroborated: repair only, never move");
        cp.pinned=false; cp.probe_fail_streak=0;
        cp.board_internet_ok=true; cp.board_dns_ok=true;
        cp.pinned=false; cp.lease_stale=false; cp.client_drops_5min=0;
        CHECK(logic_client_path_decision(&cp)==LOGIC_CP_OK,
              "v1.5.5 idle phone fresh lease: no action");
        cp.client_drops_5min=3;
        CHECK(logic_client_path_decision(&cp)==LOGIC_CP_OK,
              "v1.6.2 client churn + healthy board: advisory only");
        cp.nat_ok=false;
        CHECK(logic_client_path_decision(&cp)==LOGIC_CP_RETURN_PREV,
              "v1.6.2 structural NAT breakage: escape after repair");
    }
    /* Score staleness: boot 273ms seed capped, falls fast. */
    {
        uplink_hist_t h; logic_hist_init(&h,22,1);
        logic_hist_probe(&h,true,273,10);
        CHECK(h.net_rtt_ewma_ms<=120,"v1.5.5 first-probe seed capped");
        logic_hist_probe(&h,true,37,10);
        CHECK(h.net_rtt_ewma_ms<80,"v1.5.5 EWMA falls fast to live");
        CHECK(!logic_degraded_ex(58,-68,37,0,97),
              "v1.5.5 idle unknown speed + 37ms not degraded");
        CHECK(logic_degraded_ex(58,-68,250,0,97),
              "v1.5.5 measured high RTT still degraded");
    }
    CHECK(!logic_channel_advice_needed(6,0),
          "v1.5.5 ch9 low crowding: no router advice");
    CHECK(logic_channel_advice_needed(40,5),
          "v1.5.5 real crowding: advice allowed");
    printf("ALL %d CHECKS PASSED\n", passed);
    return 0;
}
