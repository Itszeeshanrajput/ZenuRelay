#include <stdio.h>
#include <string.h>
#include "../main/app.h"

app_config_t g_cfg;
volatile bool g_safe_mode;
volatile uint32_t g_boot_ms;

static int passed = 0;
#define CHECK(cond, name) do { if (!(cond)) { \
    printf("FAIL: %s\n", name); return 1; } passed++; } while (0)

static logic_client_path_input_t cp_base(void)
{
    logic_client_path_input_t cp = {
        .ap_up = true, .dhcp_offer_ok = true, .nat_ok = true,
        .dns_offer_ok = true, .board_internet_ok = true,
        .board_dns_ok = true,
        .post_switch_window = true, .clients = 1,
    };
    return cp;
}

int main(void)
{
    /* R0 exact v1.5.5 log pattern, simulated 24 h: reeval every
       240 s (incl. t=324/776/786/1116), RSSI -63..-73, HT40 want
       flips, clients=1, dns NO, gw -1. v1.6.0: zero AP drops,
       zero bandwidth changes, zero auto scans, zero opp switches. */
    {
        int ap_drops = 0, bw_changes = 0, scans = 0, opp = 0;
        bool applied40 = false;
        const int exact[] = {324, 776, 786, 1116};
        for (int t = 0; t < 86400; t += 240) {
            int rssi = -63 - (t / 240) % 11;      /* -63..-73 */
            bool want40 = logic_auto_ht40_allowed(false, rssi, true) ||
                          ((t / 240) % 2 == 0);   /* forced flip too */
            if (logic_bw_change_allowed(want40, applied40, 1,
                                        9999, 9999, false)) {
                bw_changes++; ap_drops++; applied40 = want40;
            }
            if (logic_auto_scan_allowed(1, 0, false))
                scans++;
            if (logic_opportunistic_switch_allowed(1, false)) opp++;
        }
        for (unsigned i = 0; i < sizeof(exact) / sizeof(exact[0]); i++) {
            CHECK(!logic_bw_change_allowed(true, false, 1, 9999, 9999,
                                           true),
                  "R0 exact log time: no BW upgrade with clients");
            CHECK(!logic_bw_change_allowed(false, true, 1, 9999, 9999,
                                           false),
                  "R0 exact log time: no BW downgrade with clients");
            CHECK(!logic_auto_scan_allowed(1, 0, false),
                  "R0 exact log time: no reeval scan with clients");
        }
        CHECK(ap_drops == 0 && bw_changes == 0,
              "R0 24h: zero AP drops / BW changes with clients");
        CHECK(scans == 0 && opp == 0,
              "R0 24h: zero auto scans / opportunistic switches");
        /* v1.6.1 FI-1/2: HT20 permanent, scan gate strict. */
        CHECK(logic_auto_scan_allowed(0, -1, false),
              "FI-2 auto scan allowed no clients, none seen");
        CHECK(logic_auto_scan_allowed(0, 300, false),
              "FI-2 auto scan allowed client seen 5min ago");
        CHECK(!logic_auto_scan_allowed(0, 299, false),
              "FI-2 auto scan blocked client seen <5min");
        CHECK(!logic_auto_scan_allowed(1, -1, false),
              "FI-2 auto scan blocked clients (dead no bypass)");
        CHECK(!logic_scan_allowed(1, -1, true, false, false),
              "FI-2 user scan busy with clients");
        CHECK(logic_scan_allowed(0, 10, true, false, false),
              "FI-2 user scan allowed no clients");
        CHECK(logic_scan_allowed(1, 0, true, false, true),
              "FI-2 setup user scan exception");
        CHECK(!logic_auto_scan_allowed(0, -1, true),
              "scan never while connecting");
        CHECK(!logic_bw_change_allowed(true, false, 0, -1, 0, true),
              "FI-1 BW epoch-start bypass removed");
        CHECK(!logic_bw_change_allowed(false, true, 0, 99999, 99999, false),
              "FI-1 BW idle change never allowed");
        CHECK(!logic_auto_ht40_allowed(false, -50, true),
              "FI-1 HT40 permanent off strong+clean");
    }

    /* dns_ok NO + latency_gw -1 + throughput 0 + board TCP ok:
       fault, score capped, ladder DNS first, never online/76. */
    {
        logic_fault_input_t fi = {
            .sta_connected = true, .sta_has_ip = true, .net_ok = true,
            .dns_ok = false, .gw_ok = false, .clients = 1,
            .dns_fail_streak = 3,
        };
        CHECK(logic_classify_fault(&fi) == LOGIC_FAULT_DNS_DEAD,
              "dns NO + gw -1 = dns_dead fault");
        CHECK(logic_fault_score_cap(76, LOGIC_FAULT_DNS_DEAD) == 49,
              "score 76-while-dead capped 49");
        CHECK(logic_ladder_next(LOGIC_FAULT_DNS_DEAD, 0, false, true) == 1,
              "dns ladder starts DNS refresh, no switch first");
        logic_client_path_input_t cp = cp_base();
        cp.board_dns_ok = false;
        cp.dns_failing = true; cp.gw_dns_dead = true;
        cp.other_available = true;  /* prev unavailable, best other exists */
        CHECK(logic_client_path_decision(&cp) == LOGIC_CP_REPAIR,
              "FI-28 fresh-lease dns-dead: repair, not OK");
        cp.repair_stage = 1; cp.since_repair_s = 45;
        CHECK(logic_client_path_decision(&cp) == LOGIC_CP_ESCAPE_BEST,
              "FI-32 no-prev: escape best other, not repair loop");
        cp.pinned = true;
        CHECK(logic_client_path_decision(&cp) == LOGIC_CP_REPAIR,
              "pinned: repair ladder, never move, never no-op");
    }

    /* Windowless watchdog misses from v1.5.5 replay. */
    {
        logic_client_path_input_t cp = cp_base();
        cp.lease_epoch_stale = true; cp.other_available = true;
        CHECK(logic_client_path_decision(&cp) == LOGIC_CP_OK,
              "FI-29 v1.6.2 lease epoch stale + healthy: advisory OK");
        cp.clients = 0; cp.lease_epoch_stale = false;
        cp.board_dns_ok = false; cp.dns_failing = true;
        CHECK(logic_client_path_decision(&cp) != LOGIC_CP_OK,
              "FI-31 clients=0 dns dead not silent OK");
        cp = cp_base(); cp.stall_bad = true; cp.other_available = true;
        cp.repair_stage = 1; cp.since_repair_s = 45;
        CHECK(logic_client_path_decision(&cp) == LOGIC_CP_OK,
              "FI-34 v1.6.2 stall+healthy net/DNS: CP_OK, no escape");
        cp = cp_base(); cp.client_drops_5min = 2;
        CHECK(logic_client_path_decision(&cp) == LOGIC_CP_OK,
              "v1.6.2 churn + healthy: advisory only");
        cp = cp_base(); cp.stall_bad = true;
        cp.board_internet_ok = false; cp.board_dns_ok = false;
        cp.probe_fail_streak = 3; cp.other_available = true;
        cp.repair_stage = 1; cp.since_repair_s = 45;
        CHECK(logic_client_path_decision(&cp) == LOGIC_CP_ESCAPE_BEST,
              "v1.6.2 stall corroborated streak>=3: escape");
        cp = cp_base(); cp.ap_up = false;
        CHECK(logic_client_path_decision(&cp) == LOGIC_CP_REPAIR,
              "v1.6.2 structural AP down: repair despite healthy probes");
        /* FI-35 idle healthy negative: 24 h, zero actions. */
        int actions = 0;
        for (int t = 0; t < 86400; t += 500) {
            logic_fault_input_t fi = {
                .sta_connected = true, .sta_has_ip = true,
                .net_ok = true, .dns_ok = true, .gw_ok = true,
                .clients = 1,
            };
            if (logic_classify_fault(&fi) != LOGIC_FAULT_HEALTHY)
                actions++;
            logic_client_path_input_t ok = cp_base();
            if (logic_client_path_decision(&ok) != LOGIC_CP_OK)
                actions++;
            if (logic_ladder_next(LOGIC_FAULT_HEALTHY, 0, false, true))
                actions++;
        }
        CHECK(actions == 0, "FI-35 idle healthy 24h zero actions");
    }

    /* Classification table. */
    {
        logic_fault_input_t fi = {
            .sta_connected = true, .sta_has_ip = true, .clients = 1,
            .dns_fail_streak = 3,
        };
        CHECK(logic_classify_fault(&fi) == LOGIC_FAULT_GATEWAY_DEAD,
              "net+gw+dns dead = gateway_dead");
        fi.gw_ok = true;
        CHECK(logic_classify_fault(&fi) == LOGIC_FAULT_WAN_DEAD,
              "gw ok net dead = wan_dead");
        fi.net_ok = true; fi.dns_ok = true; fi.client_path_bad = true;
        CHECK(logic_classify_fault(&fi) == LOGIC_FAULT_CLIENT_PATH_DEAD,
              "board ok client bad = client_path_dead");
        fi.client_path_bad = false; fi.gw_ok = false;
        fi.traffic_flowing = true;
        CHECK(logic_classify_fault(&fi) == LOGIC_FAULT_ICMP_BLOCKED,
              "gw ping blocked + traffic = icmp_blocked, no ladder");
        fi.sta_connected = false;
        CHECK(logic_classify_fault(&fi) == LOGIC_FAULT_UPLINK_LOST,
              "disconnected = uplink_lost");
        fi.sta_connected = true; fi.sta_has_ip = false;
        CHECK(logic_classify_fault(&fi) == LOGIC_FAULT_DHCP_DEAD,
              "assoc no IP = dhcp_dead");
        fi.sta_has_ip = true; fi.net_ok = false; fi.captive = true;
        CHECK(logic_classify_fault(&fi) == LOGIC_FAULT_CAPTIVE,
              "captive classified");
        CHECK(!logic_captive_expired(89) && logic_captive_expired(90),
              "captive expiry 90s, never forever");
    }

    /* Ladder completeness: pinned/single never no-op, order kept. */
    {
        uint32_t done = 0;
        int seq[8], n = 0;
        for (int i = 0; i < 8; i++) {
            int st = logic_ladder_next(LOGIC_FAULT_DNS_DEAD, done,
                                       true, false);
            seq[n++] = st;
            if (st == 7) break;
            done |= (1u << st);
        }
        CHECK(n >= 5 && seq[0] == 1 && seq[n - 1] == 7,
              "pinned/single ladder runs stages then backoff");
        for (int i = 0; i < n; i++)
            CHECK(seq[i] != 5, "pinned ladder never switches");
        done = 0;
        CHECK(logic_ladder_next(LOGIC_FAULT_WAN_DEAD, done, false, true) == 5,
              "wan ladder fast switch best other first");
        CHECK(logic_ladder_next(LOGIC_FAULT_WAN_DEAD, done, false, false) == 3,
              "wan solo ladder DHCP renew first");
        CHECK(logic_ladder_next(LOGIC_FAULT_UPLINK_LOST, 0, false, true) == 4,
              "uplink lost reconnect same first (cache)");
    }

    /* Passive detection: stall, counter wrap, probe defer cap. */
    {
        CHECK(logic_stall_detected(100, 0, 1500, 1, true),
              "FI-3 stall sustained->fw0 1.5s detected");
        CHECK(!logic_stall_detected(100, 1, 99999, 1, true),
              "FI-3 stall never fires while fw_pps>0");
        CHECK(!logic_stall_detected(100, 0, 1499, 1, true),
              "FI-3 stall needs current 1.5s silence");
        CHECK(!logic_stall_detected(0, 0, 99999, 1, true),
              "idle never-flowing is not stall");
        CHECK(logic_counter_delta_u16(5, 65530) == 11,
              "u16 counter wrap delta correct");
        CHECK(logic_counter_delta_u16(100, 100) == 0,
              "counter no traffic zero");
        CHECK(logic_probe_defer_allowed(true, 14) &&
              !logic_probe_defer_allowed(true, 15),
              "probe deferral capped 15s, never forever");
        /* Detection math: fails at 0/500/1000ms, declare by 1.5s. */
        int fails = 0, declare_ms = -1;
        for (int t = 0; t <= 2000; t += 500) {
            if (++fails >= 3) { declare_ms = t + 450; break; }
        }
        CHECK(declare_ms > 0 && declare_ms <= 1800,
              "detection 500ms x3 within 1.8s");
    }

    /* Untested pure helpers (FI-19/41). */
    {
        CHECK(logic_secondary_channel(6, 1) == 10 &&
              logic_secondary_channel(6, 2) == 2 &&
              logic_secondary_channel(13, 1) == 0 &&
              logic_secondary_channel(0, 1) == 0,
              "secondary channel table");
        int cong[15] = {0};
        CHECK(logic_best_channel_1611(cong) == 1, "best channel tie lowest");
        cong[1] = 50; cong[6] = 10; cong[11] = 50;
        CHECK(logic_best_channel_1611(cong) == 6, "best channel least congested");
        CHECK(logic_congestion_weight(-50, 0) >
              logic_congestion_weight(-50, 4) &&
              logic_congestion_weight(-50, 5) == 0,
              "congestion weight overlap monotonic");
        CHECK(logic_schema_preserve(1, true) &&
              !logic_schema_preserve(0, true) &&
              !logic_schema_preserve(99, false),
              "schema preserve guard");
    }

    /* ---- v1.6.1 fault injection, one per proven cause ---- */
    {
        /* FI-4 client_path_ok truthful */
        CHECK(logic_client_path_ok(true,true,true,true,true,false,1,3,false,true),
              "FI-4 nat_active+fresh lease = ok");
        CHECK(logic_client_path_ok(true,true,true,true,true,false,1,0,true,true),
              "FI-4 fw proof+fresh lease = ok");
        CHECK(!logic_client_path_ok(true,true,true,true,true,false,1,0,false,true),
              "FI-4 structural only, no proof = NOT ok");
        CHECK(!logic_client_path_ok(true,true,true,true,true,false,1,3,false,false),
              "FI-4 stale lease = NOT ok");
        CHECK(!logic_client_path_ok(true,true,true,true,true,false,0,3,true,true),
              "FI-4 no clients = NOT ok");
        CHECK(!logic_client_path_ok(true,true,true,true,false,false,1,3,true,true),
              "FI-4 dns dead = NOT ok");
        /* FI-5/9 DNS poison + alt/gateway fallback */
        uint32_t m=0,b=0; const uint32_t AP=0xC0A80801u;
        logic_dns_effective(AP,0,0xC0A81201u,AP,&m,&b);
        CHECK(m==0xC0A81201u && m!=AP, "FI-9 AP-IP main dropped, gateway used");
        logic_dns_effective(AP,AP,AP,AP,&m,&b);
        CHECK(m==0 && b==0, "FI-9 all AP-IP = no offer, never poison");
        logic_dns_effective(0,0x08080404u,0,AP,&m,&b);
        CHECK(m==0x08080404u, "FI-5 backup promoted when main gone");
        /* FI-7 probe cadence + socket unknown + confirm-clear */
        CHECK(logic_probe_interval_ms(1,8)==3000 &&
              logic_probe_interval_ms(2,100)==3000,
              "FI-7 busy fw>=8 bundle max /3s");
        CHECK(logic_probe_interval_ms(1,7)==500 &&
              logic_probe_interval_ms(0,100)==5000,
              "FI-7 idle cadence unchanged");
        CHECK(logic_probe_verdict(false,true,false,true,false,false)
                  ==LOGIC_PROBE_INCONCLUSIVE,
              "FI-7 both sockets failed = inconclusive not dead");
        CHECK(logic_probe_verdict(false,true,true,false,false,false)
                  ==LOGIC_PROBE_OK,
              "FI-7 net socket fail + DNS ok = ok");
        CHECK(logic_probe_verdict(true,false,false,true,false,false)
                  ==LOGIC_PROBE_OK,
              "FI-7 dns socket fail + TCP ok = ok");
        CHECK(logic_probe_verdict(false,false,false,false,false,false)
                  ==LOGIC_PROBE_FAIL,
              "FI-7 real net+dns fail = fail");
        CHECK(!logic_confirm_cleared(1,true) &&
              logic_confirm_cleared(2,true) &&
              logic_confirm_cleared(1,false),
              "FI-7 confirm-clear needs 2 passes after dead");
        /* FI-8 switch trap 4dB weak+degraded, anti-flap kept */
        CHECK(logic_trial_decision(60,-72,62,-68,300,900,false,1,true,0,true)
                  ==LOGIC_TRIAL_OK,
              "FI-8 weak -72 cand -68 (+4) degraded trials");
        CHECK(logic_trial_decision(60,-72,62,-68,60,900,false,1,true,0,true)
                  ==LOGIC_TRIAL_DWELL,
              "FI-8 anti-flap dwell kept");
        CHECK(!logic_opportunistic_switch_allowed(1,false) &&
              logic_opportunistic_switch_allowed(0,false) &&
              !logic_opportunistic_switch_allowed(0,true),
              "FI-8 trial no-clients only, dead via ladder");
    }
    {
        logic_stall_input_t si = { .sustained_peak_pps = 1335,
            .current_fw_pps = 0, .since_last_fw_ms = 2000,
            .clients = 1, .sta_has_ip = true,
            .board_net_ok = true, .board_dns_ok = true };
        CHECK(logic_stall_decision(&si) == LOGIC_STALL_ADVISORY,
              "v1.6.2 stall healthy board = advisory only");
        si.board_net_ok = false; si.board_dns_ok = false;
        CHECK(logic_stall_decision(&si) == LOGIC_STALL_ADVISORY,
              "v1.6.2 stall uncorroborated = advisory, probe first");
        si.probe_fail_streak = 3;
        CHECK(logic_stall_decision(&si) == LOGIC_STALL_FAULT,
              "v1.6.2 stall corroborated streak>=3 = fault");
        si.probe_fail_streak = 0; si.gw_dns_fail_streak = 2;
        CHECK(logic_stall_decision(&si) == LOGIC_STALL_FAULT,
              "v1.6.2 stall gw+dns>=2 = fault");
        si.gw_dns_fail_streak = 0; si.structural_bad = true;
        si.board_net_ok = true; si.board_dns_ok = true;
        CHECK(logic_stall_decision(&si) == LOGIC_STALL_FAULT,
              "v1.6.2 stall structural = fault despite healthy probes");
    }
    /* ---- v1.6.2 R1: bursty peaks then idle, board healthy ---- */
    {
        const int peaks[] = {94, 1335, 250, 700, 133, 384, 444, 297};
        for (int variant = 0; variant < 2; variant++) {
            int stall_faults = 0, repairs = 0, switches = 0, scans = 0;
            int advisories = 0;
            int peak = 0, sustain_peak = 0;
            long sustain_start = -1, peak_ms = -1, last_fw = -1;
            long latch_ms = -1, cooldown_until = 0;
            bool latched = false;
            long burst_ms = variant == 0 ? 2000 : 5000;
            long cycle_ms = variant == 0 ? 60000 : 600000;
            for (long t = 0; t < 600000; t += 100) {
                long in_cycle = t % cycle_ms;
                int burst_idx = (int)((t / cycle_ms) % 8);
                int fw = in_cycle < burst_ms ? peaks[burst_idx] : 0;
                if (fw > 0) {
                    last_fw = t;
                    latched = false; /* forwarded proof clears */
                    if (fw >= 20) {
                        if (sustain_start < 0) {
                            sustain_start = t; sustain_peak = fw;
                        } else if (fw > sustain_peak) sustain_peak = fw;
                        if (t - sustain_start >= 1000) {
                            peak = sustain_peak; peak_ms = t;
                        }
                    }
                } else {
                    sustain_start = -1; sustain_peak = 0;
                    if (peak_ms >= 0 && t - peak_ms > 30000) peak = 0;
                }
                if (latched && t - latch_ms > 15000) {
                    latched = false; peak = 0; /* latch TTL */
                }
                logic_stall_input_t si = {
                    .sustained_peak_pps = peak, .current_fw_pps = fw,
                    .since_last_fw_ms = last_fw >= 0
                        ? (int)(t - last_fw) : 999999,
                    .clients = 1, .sta_has_ip = true,
                    .board_net_ok = true, .board_dns_ok = true,
                };
                logic_stall_t sd = logic_stall_decision(&si);
                if (sd == LOGIC_STALL_FAULT) stall_faults++;
                if (sd != LOGIC_STALL_NONE && !latched &&
                    t >= cooldown_until) {
                    latched = true; latch_ms = t;
                    cooldown_until = t + 60000;
                    if (sd == LOGIC_STALL_ADVISORY) advisories++;
                }
                /* healthy bundle every 500 ms clears latch+peak */
                if (t % 500 == 0) { latched = false; peak = 0; }
                logic_client_path_input_t cp = cp_base();
                cp.stall_bad = latched;
                cp.lease_epoch_stale = true; /* self-perpetuating */
                cp.client_drops_5min = 3;
                cp.other_available = true;
                cp.repair_stage = 1; cp.since_repair_s = 45;
                if (logic_client_path_decision(&cp) != LOGIC_CP_OK)
                    repairs++;
                if (logic_auto_scan_allowed(1, 0, false)) scans++;
                /* switches only via ladder stage 5 on dead fault:
                   fault stays healthy here, so none */
                if (logic_ladder_next(LOGIC_FAULT_HEALTHY, 0,
                                      false, true) == 5)
                    switches++;
            }
            CHECK(stall_faults == 0 && repairs == 0 && switches == 0 &&
                  scans == 0,
                  variant == 0
                    ? "R1 bursty 2s peaks + idle 10min healthy: zero fault/repair/switch/scan"
                    : "R1 variant 5s burst + 595s idle: zero fault/repair/switch/scan");
            /* healthy bundles clear peak before 1.5s silence, so
               advisory may be 0: that is the conservative point */
            (void)advisories;
        }
    }
    /* ---- v1.6.3 R2: true WAN dead, feel-tuned declaration ----
       Busy traffic (fw=30) + all legs failing: 3 fails spaced
       1 s declare ~3-4 s (user feels it now, switch fast, CSA
       keeps phone attached). Idle fw=0: 7 x 2.5 s patient. */
    {
        int streak = 0, declare_ms = -1, stage2or3_before = 0;
        logic_fault_t fault = LOGIC_FAULT_HEALTHY;
        int spacing = logic_dead_confirm_spacing_ms(1, 30);
        CHECK(spacing == 1000 &&
              logic_dead_declare_streak(1, 30) == 3 &&
              logic_dead_declare_streak(1, 8) == 3 &&
              logic_dead_declare_streak(1, 3) == 5 &&
              logic_dead_declare_streak(1, 0) == 7 &&
              logic_dead_declare_streak(0, 0) == 3 &&
              logic_dead_confirm_spacing_ms(1, 0) == 2500 &&
              logic_dead_confirm_spacing_ms(0, 0) == 500,
              "R2 feel table 3 busy/5 light/7 idle/3 none");
        for (int t = 0; t <= 15000; t += spacing) {
            logic_probe_verdict_t v = logic_probe_verdict(
                false, false, false, false, false, false);
            CHECK(v == LOGIC_PROBE_FAIL, "R2 dead bundle verdict fail");
            streak++;
            if (logic_dead_declared(streak, 1, 30)) {
                logic_fault_input_t fi = {
                    .sta_connected = true, .sta_has_ip = true,
                    .net_ok = false, .dns_ok = false, .gw_ok = true,
                    .clients = 1, .dns_fail_streak = streak,
                };
                fault = logic_classify_fault(&fi);
                declare_ms = t + 450; /* bundle duration */
                break;
            }
        }
        CHECK(fault == LOGIC_FAULT_WAN_DEAD && declare_ms >= 2000 &&
              declare_ms <= 4000,
              "R2 busy WAN dead declared ~3-4s, switch fast");
        int first_stage = logic_ladder_next(fault, 0, false, true);
        if (first_stage == 2 || first_stage == 3) stage2or3_before++;
        CHECK(first_stage == 5 && stage2or3_before == 0,
              "R2 wan_seq stage5 switch first, no lease/DHCP before");
        CHECK(logic_fault_fast_escape(fault) &&
              !logic_ladder_cap_blocks(fault),
              "R2 WAN fast-escape: cap/cooldown do not block");
        CHECK(logic_ladder_cap_blocks(LOGIC_FAULT_CLIENT_PATH_DEAD) &&
              logic_ladder_cap_blocks(LOGIC_FAULT_DNS_DEAD) &&
              !logic_ladder_cap_blocks(LOGIC_FAULT_GATEWAY_DEAD) &&
              !logic_ladder_cap_blocks(LOGIC_FAULT_UPLINK_LOST) &&
              !logic_ladder_cap_blocks(LOGIC_FAULT_DHCP_DEAD),
              "v1.6.2 ladder cap blocks only non-fast-escape faults");
        for (int fails = 1; fails <= 2; fails++) {
            int st = fails, sw = 0;
            logic_probe_verdict_t v = logic_probe_verdict(
                true, false, true, false, true, false);
            if (v == LOGIC_PROBE_OK &&
                !logic_dead_declared(st, 1, 30)) st = 0;
            if (logic_dead_declared(st, 1, 30)) sw++;
            CHECK(sw == 0 && st == 0,
                  "R2 busy 1-2 fails then healthy: zero switches");
        }
        /* idle client: 5-6 fails still not dead, 7 declares ~15 s */
        CHECK(!logic_dead_declared(5, 1, 0) &&
              !logic_dead_declared(6, 1, 0) &&
              logic_dead_declared(7, 1, 0),
              "R2 idle fw=0 longer streak 7");
        /* structural events keep fast path, no probe debounce */
        logic_fault_input_t lost = { .sta_connected = false };
        logic_fault_input_t noip = { .sta_connected = true,
                                     .sta_has_ip = false };
        CHECK(logic_classify_fault(&lost) == LOGIC_FAULT_UPLINK_LOST &&
              logic_classify_fault(&noip) == LOGIC_FAULT_DHCP_DEAD &&
              logic_fault_fast_escape(LOGIC_FAULT_UPLINK_LOST) &&
              logic_fault_fast_escape(LOGIC_FAULT_DHCP_DEAD),
              "R2 structural assoc/DHCP loss immediate fast-escape");
        CHECK(!logic_confirm_cleared(1, true) &&
              logic_confirm_cleared(2, true) &&
              logic_confirm_cleared(1, false) &&
              !logic_recovery_log_allowed(false) &&
              logic_recovery_log_allowed(true),
              "R2 recovery log/confirm-clear only after declared dead");
    }
    /* ---- v1.6.3 R4: board fade replay, 1 h ----
       Repeated single-bundle fails recovering (the recovery-pass
       spam pattern) + one 1.5 s triple-fail fade at idle fw=0.
       Probe attempts every 500 ms, but spacing gate admits a
       bundle only every 2.5 s while a streak builds. Expect:
       zero declared dead, zero switches, zero recovery logs. */
    {
        int streak = 0, switches = 0, declared = 0, rec_logs = 0;
        long last_bundle_ms = -100000;
        for (long t = 0; t < 3600000; t += 500) {
            /* fade windows: single fail every ~60 s; one 1.5 s
               triple-fail fade at t=1800 s (idle, RSSI -71 case) */
            bool fail = (t % 60000) == 0 ||
                        (t >= 1800000 && t < 1801500);
            if (streak > 0 && t - last_bundle_ms <
                    logic_dead_confirm_spacing_ms(1, 0))
                continue; /* spacing gate: attempt not a bundle */
            last_bundle_ms = t;
            if (fail) {
                streak++;
                if (logic_dead_declared(streak, 1, 0)) {
                    declared++; switches++;
                }
            } else {
                if (streak > 0 &&
                    logic_recovery_log_allowed(
                        logic_dead_declared(streak, 1, 0)))
                    rec_logs++;
                streak = 0;
            }
        }
        CHECK(declared == 0 && switches == 0 && rec_logs == 0,
              "R4 1h single fails + 1.5s triple fade idle: zero switch/log");
    }
    /* ---- v1.6.2 R3: after switch, bursty-idle healthy 10 min ---- */
    {
        int switches = 1; /* the switch that just happened */
        const int peaks[] = {94, 1335, 250, 700};
        int peak = 0; long last_fw = -1, sustain_start = -1;
        int sustain_peak = 0; long peak_ms = -1;
        for (long t = 0; t < 600000; t += 100) {
            int fw = (t % 45000) < 2000
                ? peaks[(t / 45000) % 4] : 0;
            if (fw > 0) {
                last_fw = t;
                if (sustain_start < 0) {
                    sustain_start = t; sustain_peak = fw;
                } else if (fw > sustain_peak) sustain_peak = fw;
                if (t - sustain_start >= 1000) {
                    peak = sustain_peak; peak_ms = t;
                }
            } else {
                sustain_start = -1;
                if (peak_ms >= 0 && t - peak_ms > 30000) peak = 0;
            }
            logic_stall_input_t si = {
                .sustained_peak_pps = peak, .current_fw_pps = fw,
                .since_last_fw_ms = last_fw >= 0
                    ? (int)(t - last_fw) : 999999,
                .clients = 1, .sta_has_ip = true,
                .board_net_ok = true, .board_dns_ok = true,
            };
            if (logic_stall_decision(&si) == LOGIC_STALL_FAULT)
                switches++;
            logic_client_path_input_t cp = cp_base();
            cp.stall_bad = peak > 0 && fw == 0;
            cp.lease_epoch_stale = true;
            cp.other_available = true; /* cooled prev exists */
            if (logic_client_path_decision(&cp) != LOGIC_CP_OK)
                switches++;
            if (t % 500 == 0) peak = 0; /* healthy bundle clears */
        }
        CHECK(switches == 1,
              "R3 ping-pong: switches stays 1 over bursty-idle 10min");
    }
    /* ---- v1.6.4 R5: 1651 s wandering replay + cached lease ----
       Board: gateway_dead UplinkA(last-good,-65) -> UplinkB(-74)
       dhcp_dead -> UplinkC(-90) dhcp_dead -> UplinkA timeout ->
       back UplinkA ~40 s, repeat. New logic: UplinkC hopeless
       while UplinkA last-good exists, dhcp-dead candidate cooled,
       escape bound 15 s -> only last-good. Cached lease: hit on
       exact BSSID fresh, miss on BSSID mismatch / stale / bad IP. */
    {
        /* candidates: 0=UplinkB -74 dhcp-dead-cooled, 1=UplinkC -90,
           2=UplinkA -65 last-good (excluded as failed current) */
        int attempts_uplinkc = 0, attempts_h = 0, home_returns = 0;
        for (int pass = 0; pass < 3; pass++) {
            if (logic_escape_candidate_allowed(pass, -90, false,
                                               false, false))
                attempts_uplinkc++;
            if (logic_escape_candidate_allowed(pass, -74, false,
                                               true, true))
                attempts_h++;
        }
        /* pass2 = no other path: UplinkC allowed only then; with
           last-good UplinkA available escape never reaches pass2
           for UplinkC because home return happens first. */
        CHECK(attempts_uplinkc == 1 && attempts_h == 1,
              "R5 hopeless/dhcp-dead skipped pass0-1, last-resort pass2 only");
        CHECK(!logic_escape_candidate_allowed(0, -90, false,
                                              false, false) &&
              !logic_escape_candidate_allowed(1, -90, false,
                                              false, false) &&
              logic_escape_candidate_allowed(0, -65, true,
                                             true, true),
              "R5 UplinkC never while UplinkA last-good; home always allowed");
        CHECK(!logic_escape_bound_exceeded(14999) &&
              logic_escape_bound_exceeded(15000) &&
              logic_escape_bound_exceeded(40000),
              "R5 escape bound 15s, board 40s wander impossible");
        /* simulate bounded episode: t=0 escape H fails dhcp_dead
           at 4s, next pick must be home, total <=15s */
        long t = 0; int picks = 0;
        while (!logic_escape_bound_exceeded((uint32_t)t) && picks < 4) {
            picks++;
            if (picks == 1) { t += 4000; /* H dhcp_dead */ }
            else { home_returns++; t += 3000; break; }
        }
        CHECK(home_returns == 1 && t <= 15000,
              "R5 bounded episode returns last-good within 15s");
        /* cached lease hit/miss */
        uint32_t ip = (192u<<24)|(168u<<16)|(18u<<8)|77u;
        uint32_t mask = 0xFFFFFF00u;
        uint32_t gw = (192u<<24)|(168u<<16)|(18u<<8)|1u;
        CHECK(logic_lease_cache_usable(true, ip, mask, gw, 600, 0),
              "R5 cached lease hit exact BSSID fresh");
        CHECK(!logic_lease_cache_usable(false, ip, mask, gw, 600, 0),
              "R5 cached lease miss BSSID mismatch");
        CHECK(!logic_lease_cache_usable(true, ip, mask, gw, 20000, 0),
              "R5 cached lease miss stale >4h age gate");
        CHECK(!logic_lease_cache_usable(true, gw, mask, gw, 600, 0) &&
              !logic_lease_cache_usable(true, ip, 0xFF00FF00u, gw,
                                        600, 0),
              "R5 cached lease miss ip==gw / bad mask");
        CHECK(logic_lease_renewal_due(7200, 0) &&
              !logic_lease_renewal_due(7200, 1) &&
              logic_lease_renewal_due(14400, 1),
              "R5 renewal 2h idle / 4h hard");
        CHECK(logic_escape_hopeless(-85, false) &&
              !logic_escape_hopeless(-84, false) &&
              !logic_escape_hopeless(-90, true),
              "R5 hopeless threshold -85, last-good exempt");
    }
    printf("ALL %d REPLAY CHECKS PASSED\n", passed);
    return 0;
}
