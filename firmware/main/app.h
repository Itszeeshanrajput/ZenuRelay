#pragma once
#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>
#include <string.h>

#define FW_VERSION "1.6.5"
#define MAX_UPLINKS 12
#define MAX_RESERVATIONS 8
#define MAX_DENYLIST 8
#define MAX_CLIENTS_CAP 8

typedef struct {
    char ssid[33];
    char password[65];
    uint8_t enabled;
    uint8_t priority;      /* 0..10, higher preferred */
    uint8_t metered;       /* phone hotspot / data cap */
    uint8_t hidden;
    int8_t  last_rssi;
    uint8_t last_channel;
    uint32_t ok_count;
    uint32_t fail_count;
} uplink_cfg_t;

typedef struct {
    uint8_t mac[6];
    uint8_t last_octet;    /* host octet in AP subnet */
    char name[24];
} reservation_t;

typedef struct {
    uint32_t magic;        /* 'RPT1' */
    uint32_t schema;       /* 1 */
    uint32_t seq;
    uint8_t configured;
    char ap_ssid[33];
    char ap_password[65];
    uint8_t admin_salt[16];
    uint8_t admin_hash[32];
    uplink_cfg_t uplinks[MAX_UPLINKS];
    int8_t pin_index;      /* -1 = auto, else pinned uplink index */
    uint8_t sensitivity;   /* 0 stable, 1 balanced, 2 fast */
    uint8_t mode;          /* 0 balanced, 1 low-latency: faster probes/failover (v1.2.0, real effect) */
    uint8_t led_mode;      /* 0 on dim, 1 off (faults still show), 2 bright */
    uint8_t language;      /* 0 english, 1 urdu */
    uint8_t hide_ssid;
    uint8_t max_clients;   /* 1..8 */
    uint8_t ap_subnet_octet; /* encoded AP net: 1..254=192.168.X.1, 0=10.77.0.1, 255=172.31.0.1 */
    uint8_t ht20_only;     /* v1.6.1: legacy field, ignored: HT20 permanent both legs */
    uint8_t refresh_clients_on_switch;
    uint8_t portal_from_uplink; /* default 0 */
    char country[3];       /* default "PK" (user in Pakistan); old "01" migrated once, see config.c */
    int8_t tx_power_dbm;   /* 0 = max legal for country (80 qdBm req, country caps), else 2..20 */
    reservation_t reservations[MAX_RESERVATIONS];
    uint8_t denylist[MAX_DENYLIST][6];
    uint32_t crc;          /* crc32 over struct with crc=0 */
} app_config_t;

/* ---- pure logic (host-testable, logic.c) ---- */
uint32_t logic_crc32(const void *data, size_t len);
uint32_t logic_crc32_begin(void);
uint32_t logic_crc32_update(uint32_t crc, const void *data, size_t len);
uint32_t logic_crc32_final(uint32_t crc);
bool logic_country_supported(const char *cc);
bool logic_common_password(const char *pw);
bool logic_mac_usable(const uint8_t mac[6]); /* not zero/broadcast/multicast */
bool logic_terminal_disconnect(int reason);
int logic_utf8_seq_len(const unsigned char *s); /* valid seq len or 0 */
typedef struct { uint32_t h[8]; uint64_t len; uint8_t buf[64]; size_t buflen; } sha256_ctx_t;
void logic_sha256_init(sha256_ctx_t *c);
void logic_sha256_update(sha256_ctx_t *c, const void *data, size_t len);
void logic_sha256_final(sha256_ctx_t *c, uint8_t out[32]);
void logic_sha256(const void *data, size_t len, uint8_t out[32]);
int logic_score(int rssi, int channel, int current_channel, int neighbours,
                int rtt_ms, int loss_pct, int internet_ok, int priority,
                int metered, int history_ok_pct);
bool logic_should_switch(int cur_score, int cand_score, bool same_channel,
                         int sensitivity, int dwell_s, bool emergency,
                         bool busy_traffic);
/* ---- v1.3.0 auto-best: measured speed/latency beat raw signal ----
   Per-uplink EWMA history (RAM in wifi_mgr, success seeded from the
   persisted ok/fail counts; no config-schema change). A far WiFi that
   measured fast must beat a near WiFi that measured slow, so signal is
   only 10/100 and measured throughput+latency are 52/100. */
typedef struct {
    int32_t net_rtt_ewma_ms;        /* internet TCP RTT EWMA, -1 unknown */
    int32_t gw_rtt_ewma_ms;         /* gateway ICMP RTT EWMA, -1 unknown */
    int32_t success_pct_ewma;       /* probe success EWMA 0..100, -1 unknown */
    uint32_t throughput_kbps_ewma;  /* observed under demand, 0 unknown */
    uint32_t tp_updated_ms;         /* v1.6.2: throughput EWMA expiry clock */
    bool tp_saturated;              /* v1.6.2: low rate proven saturated */
    uint32_t samples;               /* probe samples folded in */
    uint32_t disconnects;           /* failures/disconnects this boot */
} uplink_hist_t;
/* Composite score parts, sum of components - metered_penalty = total.
   Weights: throughput 28, latency 24, reliability 15, signal 10,
   internet 10, channel/congestion 8, priority 5 (=100), metered -12. */
typedef struct {
    int total;
    int signal;       /* 0..10, saturates at -58 dBm, 0 at -88 */
    int channel;      /* 0..8 congestion + 1/6/11 + same-channel */
    int latency;      /* 0..24 net RTT EWMA (gw+15 fallback), unknown 12 */
    int throughput;   /* 0..28 observed kbps log table, unknown 11 */
    int reliability;  /* 0..15 success EWMA - disconnect penalty (cap 2) */
    int internet;     /* 0..10 ok=10 unknown=5 dead=0 */
    int priority;     /* 0..5 */
    int metered_penalty; /* 0 or 12 */
} logic_score_parts_t;
typedef struct {
    int rssi;
    int channel;
    int current_channel;
    int neighbours;   /* weighted-congestion equivalent 0..10 */
    int internet_ok;  /* 1 ok, 0 dead, -1 unknown/predicted by caller */
    int priority;
    int metered;
    const uplink_hist_t *hist; /* may be NULL = no history */
} logic_score_input_t;
void logic_hist_init(uplink_hist_t *h, uint32_t ok_count, uint32_t fail_count);
void logic_hist_probe(uplink_hist_t *h, bool internet_ok,
                      int net_rtt_ms, int gw_rtt_ms);
void logic_hist_throughput(uplink_hist_t *h, uint32_t observed_kbps);
void logic_hist_throughput_at(uplink_hist_t *h, uint32_t observed_kbps,
                              uint32_t now_ms, bool saturated);
void logic_hist_disconnect(uplink_hist_t *h);
/* Age-decayed copy: success shrinks to neutral 60 (6 h half-life),
   throughput halves per 12 h, RTT forgotten after 24 h. */
void logic_hist_decayed(const uplink_hist_t *h, uint32_t age_s,
                        uplink_hist_t *out);
int logic_latency_points(int rtt_ms);        /* <0 unknown -> 12 */
int logic_throughput_points(uint32_t kbps);  /* 0 unknown -> 11 */
int logic_score_ex(const logic_score_input_t *in, logic_score_parts_t *out);
/* Hysteresis+dwell anti-flap. A candidate proven >=~4x faster
   (throughput points diff >=11) needs no margin and may leave even a
   "good enough" uplink; otherwise margin same-ch 4 / diff-ch 8
   (stable +4, fast -2), dwell 600/300/120 s by sensitivity. */
bool logic_should_switch_ex(const logic_score_parts_t *cur,
                            const logic_score_parts_t *cand,
                            bool same_channel, int sensitivity,
                            int dwell_s, bool emergency, bool busy_traffic);
/* Exploration: current proven slow (observed <2.5 Mbps, RTT >180 ms,
   or score <62) and candidate unmeasured -> trial it (caller bounds
   with per-candidate cooldown + validation/rollback). Without this a
   never-tried far-fast WiFi could never earn the history to win. */
bool logic_clearly_better(int cur_score, int cur_rssi,
                          int cand_score, int cand_rssi,
                          int dwell_s, int boot_age_s, bool busy_traffic);
/* ---- v1.5.4 periodic re-eval + trial (board log: UplinkB -70 score74,
   UplinkA last -64, boot_reeval scan no switch, next_scan 939 s).
   Root cause: score 74 is not "degraded" so no rescan for ~15 min,
   and clearly-better needed +8 dB, so a +6 dB candidate never
   trialled. Fix: weak current (RSSI <=-68) re-evals on a fresh scan
   every 3-4 min even when the score looks OK; a candidate >=6 dB
   stronger trials with rollback-if-worse. Anti-flap: 45 s dwell
   floor always; a marginal (+6..7 dB) trial after the boot window
   must also satisfy the full min dwell + switch budget, only a
   clearly-better trial (+8 dB or score +10) may break budget (and
   dwell down to 300 s, as logic_clearly_better already allowed);
   per-candidate trial cooldown is enforced by the caller. ---- */
int logic_reeval_interval_s(int cur_rssi, bool low_latency);
typedef enum {
    LOGIC_TRIAL_OK = 0,     /* trial the candidate */
    LOGIC_TRIAL_CUR_GOOD,   /* current strong/good: no trial needed */
    LOGIC_TRIAL_NO_6DB,     /* candidate not >=6 dB stronger */
    LOGIC_TRIAL_SCORE_FLOOR,/* strong but measured-slow/dead/metered */
    LOGIC_TRIAL_BUSY,       /* low-rate traffic (call/game) protected */
    LOGIC_TRIAL_COOLDOWN,   /* this candidate trialled recently */
    LOGIC_TRIAL_DWELL,      /* anti-flap dwell not yet satisfied */
    LOGIC_TRIAL_BUDGET      /* opportunistic switch budget exhausted */
} logic_trial_t;
logic_trial_t logic_trial_decision(int cur_score, int cur_rssi,
                                   int cand_score, int cand_rssi,
                                   int dwell_s, int boot_age_s,
                                   bool busy_traffic, int sensitivity,
                                   bool budget_ok, int cooldown_left_s,
                                   bool degraded_measured);
/* Trial verdict vs the pre-trial baseline (live score/RSSI stored at
   switch time): rollback if internet unproven, score clearly worse,
   or signal gave back the gain and score dropped with it. */
bool logic_weaker_blocked(int cur_rssi, int cand_rssi,
                          int tp_points_diff, int cand_hist_age_s);
typedef enum {
    LOGIC_CP_OK = 0, LOGIC_CP_WAIT, LOGIC_CP_REPAIR, LOGIC_CP_RETURN_PREV,
    LOGIC_CP_ESCAPE_BEST = LOGIC_CP_RETURN_PREV /* v1.6.0: best other, not only prev */
} logic_client_path_t;
typedef struct {
    bool ap_up, dhcp_offer_ok, nat_ok, dns_offer_ok;
    bool board_internet_ok, lease_stale, post_switch_window, pinned;
    /* v1.6.2 corroboration: soft evidence alone never repairs */
    bool board_dns_ok;
    int probe_fail_streak, dns_fail_streak, gw_dns_fail_streak;
    bool prev_available;
    /* v1.6.0 windowless real-path evidence (zero-init = no evidence) */
    bool dns_failing;          /* confirmed DNS streak: fault, not a label */
    bool gw_dns_dead;          /* latency_gw=-1 together with dns_ok=false */
    bool lease_epoch_stale;    /* lease predates current epoch, any age */
    bool stall_bad;            /* demand/attempts but no forwarded proof */
    bool other_available;      /* best other saved uplink exists */
    int clients, client_drops_5min, repair_stage, since_repair_s;
} logic_client_path_input_t;
logic_client_path_t logic_client_path_decision(
    const logic_client_path_input_t *in);
bool logic_channel_advice_needed(int cong_cur, int cong_best);
bool logic_trial_worse(int prev_score, int prev_rssi,
                       int cur_score, int cur_rssi, bool cur_internet_ok);
bool logic_rank_better(int cand_score, int cand_tp_pts, int cand_rssi,
                       int best_score, int best_tp_pts, int best_rssi);
bool logic_should_explore(int cur_score, uint32_t cur_throughput_kbps,
                          int cur_latency_ms, int cand_rssi,
                          bool cand_measured, int sensitivity,
                          int dwell_s, bool busy_traffic);
/* v1.3.1 anti-flap (board log 2026-12-29: switches every 10-20 s) */
int logic_min_dwell_s(int sensitivity); /* 600 stable, else 300 */
bool logic_emergency_switch_allowed(int dwell_s, int dead_s);
bool logic_should_explore2(int cur_score, uint32_t cur_throughput_kbps,
                           int cur_latency_ms, int cand_rssi,
                           bool cand_measured, int sensitivity,
                           int dwell_s, bool busy_traffic, int clients,
                           int degraded_s, int boot_age_s,
                           int cooldown_left_s);
int logic_failure_cooldown_s(int attempts); /* 60..1800 escalating */
bool logic_dns_failing(int dns_fail_streak); /* >=3 confirmed probes */
void logic_dns_effective(uint32_t main_dns, uint32_t backup_dns,
                         uint32_t gateway, uint32_t ap_ip,
                         uint32_t *out_main,
                         uint32_t *out_backup); /* never AP-IP poison */
int logic_smooth_score(int prev, int raw);
/* v1.5.0: brownout TX ladder (qdBm cap, 0=none): repeat brownouts
   cap lower, clean uptime steps back up 1dBm/30min to 17dBm. */
int logic_brownout_cap_qdbm(bool this_boot, int total_count, uint32_t uptime_s);
/* v1.5.0: max 3 opportunistic switches/hour unless degraded sustained. */
bool logic_switch_budget_ok(int switches_last_hour, bool degraded_sustained);
bool logic_degraded_ex(int score, int rssi, int net_rtt_ewma_ms,
                       uint32_t throughput_kbps_ewma, int success_pct);
/* v1.6.2 degraded with named triggers. Low observed throughput is
   demand until saturation is proven; seed-only success (samples<6)
   cannot degrade. Reason bits name the actual trigger(s). */
#define LOGIC_DEG_RSSI    (1u << 0)
#define LOGIC_DEG_RTT     (1u << 1)
#define LOGIC_DEG_SCORE   (1u << 2)
#define LOGIC_DEG_TP_SAT  (1u << 3)
#define LOGIC_DEG_SUCCESS (1u << 4)
typedef struct {
    int score, rssi, net_rtt_ewma_ms, success_pct;
    uint32_t throughput_kbps_ewma, samples;
    bool tp_saturated;
} logic_degraded_input_t;
uint32_t logic_degraded_eval(const logic_degraded_input_t *in);
/* Saturation proof: sustained high packet rate + RTT risen well
   above baseline under load. Idle/bursty low demand never proves. */
bool logic_saturation_proof(int fw_pps, int sustained_s,
                            int rtt_ms, int baseline_rtt_ms);
uint32_t logic_backoff_ms(int attempt, uint32_t jitter_seed);
bool logic_subnet_conflict(uint32_t ap_ip_host_order, uint32_t sta_ip_host_order,
                           uint32_t sta_mask_host_order);
int logic_pick_subnet_octet(int preferred, uint32_t sta_ip, uint32_t sta_mask);
bool logic_valid_ssid(const char *s);
bool logic_valid_password(const char *s); /* empty (open) or 8..63 */
int logic_clamp_int(int v, int lo, int hi);
uint32_t logic_ap_ip_host_order(int encoded_subnet);
/* Portal gate v1.0.2: client-IP only, never socket local addr.
   Unconfigured (setup): any client that can reach us is allowed, so
   setup can never lock out. Configured: peer must be in AP /24
   (actual netif subnet ap_ip, or configured subnet cfg_ap_ip). */
bool logic_portal_allowed(bool configured, bool portal_from_uplink,
                          uint32_t peer_ip, uint32_t ap_ip,
                          uint32_t cfg_ap_ip);
bool logic_version_at_least(const char *candidate, const char *current);
/* v1.0.3: setup is complete ONLY if flag set AND admin hash present AND
   AP password present. Any inconsistent/old config -> setup wizard,
   never a login page with an unknown password. */
bool logic_setup_complete(bool configured_flag, bool admin_hash_present,
                          bool ap_password_present);
/* v1.2.0 pure helpers (host-testable) */
/* Weighted congestion of one neighbour: RSSI strength x channel overlap.
   chan_delta>=5 (non-overlapping 20 MHz) contributes 0. Range 0..45. */
int logic_congestion_weight(int rssi, int chan_delta);
/* Least-congested of ch 1/6/11; congestion[] indexed by channel (0..14). */
int logic_best_channel_1611(const int congestion[15]);
/* v1.6.1: HT40 permanently off (set_bandwidth AP restarts SoftAP).
   Kept as a pure always-false gate so no caller can re-enable it. */
bool logic_auto_ht40_allowed(bool ht20_only, int rssi, bool secondary_clean);
bool logic_degraded(int score, int rssi); /* score<72 or rssi<-82 (v1.3.0) */
/* Config migration guard: any schema >=1 with valid CRC is preserved
   (fields clamped by sanitize), never wiped for being unknown/future. */
bool logic_schema_preserve(uint32_t schema, bool crc_ok);
/* second: 0 none, 1 above (+4), 2 below (-4); returns channel or 0. */
int logic_secondary_channel(int primary, int second);

/* ---- v1.6.0 event-driven, non-disruptive health (pure, host-replayed) ----
   Hard rule: checking must never drop the AP/clients/internet. Auto
   scan, bandwidth change and opportunistic switch are forbidden while
   clients are connected to a live uplink; detection is passive
   forwarded-traffic + WiFi/IP events + tiny TCP/DNS probes. Switch
   only on proven-dead current uplink (or no clients / user action). */
typedef enum {
    LOGIC_FAULT_HEALTHY = 0, LOGIC_FAULT_ICMP_BLOCKED,
    LOGIC_FAULT_DNS_DEAD, LOGIC_FAULT_WAN_DEAD,
    LOGIC_FAULT_GATEWAY_DEAD, LOGIC_FAULT_CLIENT_PATH_DEAD,
    LOGIC_FAULT_CAPTIVE, LOGIC_FAULT_UPLINK_LOST,
    LOGIC_FAULT_DHCP_DEAD
} logic_fault_t;
typedef struct {
    bool sta_connected, sta_has_ip, net_ok, dns_ok, gw_ok;
    bool captive, client_path_bad, traffic_flowing;
    int dns_fail_streak, clients;
} logic_fault_input_t;
logic_fault_t logic_classify_fault(const logic_fault_input_t *in);
const char *logic_fault_name(logic_fault_t f);
bool logic_fault_is_dead(logic_fault_t f); /* proven-dead: ladder/switch */
/* v1.6.1 bandwidth: HT20 set once before esp_wifi_start, runtime
   change NEVER allowed (any caller, epoch, clients or not). */
bool logic_bw_change_allowed(bool want40, bool applied40, int clients,
                             int since_change_s, int idle_no_client_s,
                             bool epoch_start);
/* v1.6.1 scan gate: no scan with clients (auto or user, dead uplink
   is NOT a bypass); auto scan also blocked if a client was seen in
   the last 5 min. Setup-mode user scan is the only client exception
   (no uplink internet exists to protect yet). */
bool logic_scan_allowed(int clients, int client_seen_age_s,
                        bool user_requested, bool connecting,
                        bool setup_mode);
bool logic_auto_scan_allowed(int clients, int client_seen_age_s,
                             bool connecting);
/* Opportunistic (better/trial/explore/roam) switch: no clients only.
   Dead-uplink escape and user/pin moves are separate paths. */
bool logic_opportunistic_switch_allowed(int clients, bool uplink_dead);
uint16_t logic_counter_delta_u16(uint16_t now, uint16_t prev);
/* Stall: sustained peak, current fw_pps must be 0, no forwarded
   packet for >=1500 ms. Never fires while traffic still flows. */
bool logic_stall_detected(int sustained_peak_pps, int current_fw_pps,
                          int since_last_fw_ms, int clients,
                          bool sta_has_ip);
/* v1.6.2 stall decision (wifi_mgr calls this with board health):
   burst-then-idle with healthy board net+DNS is ADVISORY only
   (log+probe, never repair/switch). FAULT needs corroboration:
   probe streak>=3, gw+dns streak>=2, or structural breakage. */
typedef enum { LOGIC_STALL_NONE = 0, LOGIC_STALL_ADVISORY,
               LOGIC_STALL_FAULT } logic_stall_t;
typedef struct {
    int sustained_peak_pps, current_fw_pps, since_last_fw_ms, clients;
    bool sta_has_ip, board_net_ok, board_dns_ok, structural_bad;
    int probe_fail_streak, dns_fail_streak, gw_dns_fail_streak;
} logic_stall_input_t;
logic_stall_t logic_stall_decision(const logic_stall_input_t *in);
bool logic_probe_defer_allowed(bool traffic_flowing, int defer_age_s);
/* Probe cadence: clients+busy traffic (fw>=8) bundle at most /3 s. */
int logic_probe_interval_ms(int clients, int fw_pps);
typedef enum { LOGIC_PROBE_OK = 0, LOGIC_PROBE_FAIL,
               LOGIC_PROBE_INCONCLUSIVE } logic_probe_verdict_t;
/* Local socket failure = unknown leg, never internet-dead proof. */
logic_probe_verdict_t logic_probe_verdict(bool net_ok, bool net_unknown,
    bool dns_ok, bool dns_unknown, bool gw_ok, bool traffic_flowing);
/* Confirm-clear: a dead episode needs 2 consecutive passes. */
bool logic_confirm_cleared(int consecutive_ok_passes, bool was_dead);
/* v1.6.3 dead declaration, feel-tuned (invisibility first):
   busy traffic (fw>=8) + all probe legs failing = user feels it
   now, declare in 3 fails spaced 1 s (~3-4 s to switch); light
   traffic = 5 x 2.5 s; idle client fw=0 = 7 x 2.5 s (~15 s,
   waiting hurts nothing, a 1-2 s fade never switches); no
   clients = 3 fast. Structural events stay immediate. */
int logic_dead_declare_streak(int clients, int fw_pps);
int logic_dead_confirm_spacing_ms(int clients, int fw_pps);
bool logic_dead_declared(int fail_streak, int clients, int fw_pps);
/* Recovery pass/confirm-clear logs only after a DECLARED dead
   fault, never for a single failed bundle that recovered. */
bool logic_recovery_log_allowed(bool declared_dead);
/* Truthful client_path_ok: structural + (nat_active>0 or recent
   forwarded proof) + fresh lease + clients present. Else false. */
bool logic_client_path_ok(bool ap_up, bool dhcp_offer_ok, bool nat_ok,
    bool dns_offer_ok, bool dns_ok, bool fault_dead, int clients,
    int nat_active, bool fw_recent_proof, bool lease_fresh);
bool logic_captive_expired(int captive_age_s);
int logic_fault_score_cap(int score, logic_fault_t f);
/* Recovery ladder next stage. Stages: 1 DNS refresh, 2 NAT/DHCP/lease
   repair, 3 same-uplink DHCP renew/reconnect-prep, 4 reconnect same,
   5 switch best other, 6 AP repair, 7 backoff-wait. done_mask bit
   (1<<stage) = already tried this episode. Pinned skips 5 only and
   cycles 1..4/6/7, never a no-op. */
int logic_ladder_next(logic_fault_t f, uint32_t done_mask, bool pinned,
                      bool other_available);
/* v1.6.2: WAN/gateway/uplink-lost/DHCP-dead are fast-escape faults
   (ladder cap and candidate cooldown do not block escape). All
   other faults: cap-hit means backoff (stage 7), never skip to a
   more disruptive stage, and cooled candidates stay cooled. */
bool logic_fault_fast_escape(logic_fault_t f);
bool logic_ladder_cap_blocks(logic_fault_t f);
/* v1.6.4 cached lease + bounded escape (pure, host-tested) */
bool logic_lease_cache_usable(bool bssid_match, uint32_t ip_host,
                              uint32_t mask_host, uint32_t gw_host,
                              uint32_t age_s, uint32_t lease_s);
bool logic_escape_hopeless(int rssi, bool is_last_good);
bool logic_escape_candidate_allowed(int pass, int rssi, bool is_last_good,
                                    bool cooled, bool dhcp_dead_cooled);
bool logic_escape_bound_exceeded(uint32_t episode_elapsed_ms);
bool logic_lease_renewal_due(uint32_t age_s, int clients);

/* ---- config.c ---- */
extern app_config_t g_cfg;
void config_load(void);
bool config_save(void);              /* A/B CRC slots, debounced by caller */
/* Candidate flow v1.1.0: mutate the returned static candidate, commit
   writes+verifies NVS first and only then swaps it into g_cfg. A failed
   save leaves the live config untouched (rollback). */
app_config_t *config_candidate_begin(void);
bool config_candidate_commit(void);
void config_defaults(app_config_t *c);
bool config_set_admin_password(const char *pw);
bool config_set_admin_password_on(app_config_t *c, const char *pw);
bool config_check_admin_password(const char *pw);
bool config_factory_erase(bool passwords_only); /* verified erase result */
void config_lock(void);
void config_unlock(void);

/* ---- faultlog.c ---- */
void faultlog_init(void);
void faultlog_add(const char *code, const char *detail);
int faultlog_count(void);
/* writes JSON array into buf, returns bytes written */
int faultlog_json(char *buf, size_t cap);
void faultlog_clear(void);
void faultlog_flush(void);
void faultlog_suppress_persist(void); /* factory erase: never resurrect */
/* Reset-reason history (NVS ring, survives reboot): one entry per boot
   with esp_reset_reason, previous boot's uptime (RTC-tracked) and the
   intentional-reboot cause when one was recorded before restarting.
   This is how a self-restart (watchdog/brownout/portal-dead) is told
   apart from a power cut in the copy log. */
void faultlog_reset_history_record(void); /* once, early in app_main */
void faultlog_rtc_uptime_tick(uint32_t uptime_s); /* supervisor, ~5 s */
void faultlog_rtc_cause_set(const char *cause); /* before esp_restart */
int faultlog_reset_history_text(char *buf, size_t cap); /* copy-log lines */
int faultlog_reset_history_json(char *buf, size_t cap); /* status API */
bool faultlog_last_reset(char *reason, size_t reason_cap,
                         char *cause, size_t cause_cap,
                         uint32_t *prev_uptime_s);

/* ---- wifi_mgr.c ---- */
typedef struct {
    bool sta_connected;
    bool sta_has_ip;
    bool internet_ok;
    bool captive_suspected;
    bool dns_ok;
    int current_uplink;        /* index or -1 */
    char current_ssid[33];
    int rssi;
    int channel;
    char sta_ip[16];
    char gateway[16];
    char dns[16];
    char dns2[16];
    char ap_ip[16];
    bool nat_ok;
    bool dhcp_offer_ok;       /* OFFER_ROUTER+OFFER_DNS applied (v1.1.2) */
    char last_lease_ip[16];
    char last_lease_host[32];
    int last_lease_age_s;     /* -1 = no lease yet */
    int ap_clients;
    int latency_gw_ms;         /* -1 unknown */
    int latency_net_ms;
    int loss_pct;
    uint32_t switch_count;
    char last_switch_reason[64];
    uint32_t last_switch_gap_ms;
    char health[32];           /* plain state name */
    bool scanning;
    bool busy_traffic;
    uint32_t throughput_kbps;
    /* v1.2.0 status (portal consumes; exact field set) */
    int bandwidth_mhz;
    int secondary_channel;
    char phy[16];
    int tx_power_qdbm;
    int score;
    bool degraded;
    char why_reason[224];
    char channel_advice[160];
    int next_scan_s;
    int ap_client_rssi;
    /* v1.3.0 auto-best explain (portal.c wiring: exact names/types) */
    int score_signal;       /* current uplink score components */
    int score_channel;
    int score_latency;
    int score_throughput;
    int score_reliability;
    int score_internet;
    int best_candidate;             /* uplink index or -1 */
    char best_candidate_ssid[33];
    int best_candidate_score;       /* 0 if none */
    int best_candidate_rssi;        /* 0 if none */
    uint32_t hist_throughput_kbps;  /* current EWMA observed, 0 unknown */
    int hist_latency_ms;            /* current net RTT EWMA, -1 unknown */
    int hist_success_pct;           /* current success EWMA, -1 unknown */
    uint32_t hist_disconnects;      /* current, this boot */
    char score_explain[192];        /* human one-liner, see wifi_mgr.c */
    uplink_hist_t uplink_hist[MAX_UPLINKS]; /* age-decayed, per uplink */
    int uplink_score[MAX_UPLINKS];  /* visible/current score, -1 n/a */
    /* AP invariant health (AP must stay up even if uplink dies) */
    bool ap_up;                /* beaconing per driver+netif checks */
    int ap_channel;            /* actual AP channel, 0 unknown */
    uint32_t ap_recoveries;    /* health-check AP re-applies this boot */
    /* v1.6.0 truthful fast-health (portal/diag; minimal UI unchanged) */
    bool board_net_ok;         /* board TCP only, never phone proof alone */
    bool client_path_ok;       /* DNS+lease epoch+forwarding evidence */
    char fault_class[24];      /* healthy/dns_dead/wan_dead/... */
    int ladder_stage;          /* 0 idle, 1..7 recovery ladder */
    uint32_t fw_pps;           /* NAT-forwarded packets/s (passive) */
    int nat_active;            /* active NAPT mappings */
    uint32_t detect_ms, connect_ms, dhcp_ms, validate_ms; /* split switch timing */
    bool channel_changed, deauth_done;
    char degraded_reason[64];  /* v1.6.2 named degraded trigger(s) */
    uint32_t heap_min_free;    /* v1.6.2 heap-min context */
    uint32_t heap_min_uptime_s, heap_min_fw_pps;
    int heap_min_nat, heap_min_clients;
} wifi_status_t;

void wifi_mgr_start(void);
void wifi_mgr_get_status(wifi_status_t *out);
typedef enum { SCAN_QUEUED = 0, SCAN_COALESCED = 1,
               SCAN_RATE_LIMITED = 2, SCAN_BUSY_CONNECTING = 3,
               SCAN_BUSY_CLIENTS = 4 } scan_req_t;
scan_req_t wifi_mgr_request_scan(bool full);
bool wifi_mgr_ap_up(void);
uint32_t wifi_mgr_scan_generation(void);
bool wifi_mgr_use_now(int index);
bool wifi_mgr_set_pin(int index);    /* -1 = auto */
void wifi_mgr_apply_ap_settings(void);
void wifi_mgr_reapply_ap_network(void); /* AP config + IP/DHCP + NAT, after setup/settings */
int wifi_mgr_scan_results_json(char *buf, size_t cap);
int wifi_mgr_clients_json(char *buf, size_t cap);
bool wifi_mgr_kick_client(const uint8_t mac[6]);
bool wifi_mgr_antenna_test_start(void); /* false if already running */
int wifi_mgr_antenna_json(char *buf, size_t cap);
uint32_t wifi_mgr_uptime_s(void);
bool wifi_mgr_forget_uplink(int index);
bool wifi_mgr_set_uplink_enabled(int index, bool enabled);
uint32_t wifi_mgr_heartbeat(void);
void *wifi_mgr_ap_netif(void);
void *wifi_mgr_sta_netif(void);

/* ---- portal.c ---- */
void portal_start(void);
void portal_restart(void);
uint32_t portal_last_ok_ms(void);
bool portal_busy_upload(void);
void portal_open_setup_window(void);       /* BOOT short press: rearm 10 min */
void portal_arm_setup_30min(void);         /* boot / factory: arm 30 min */
bool portal_setup_window_open(void);       /* setup/complete armed? page+scan always open */
int portal_setup_window_remaining_s(void);
bool portal_api_registered(void);
void portal_clear_login_guard(void);       /* BOOT short press */

/* Wrap-safe deadline check for now_ms() (wraps at 49.7 days):
   true when now is at/after deadline, for deadlines <24 days out.
   Interval checks (now - start > span) are already wrap-safe. */
static inline bool time_reached(uint32_t now, uint32_t deadline)
{
    return (int32_t)(now - deadline) >= 0;
}

/* ---- main.c shared ---- */
extern volatile bool g_safe_mode;
extern volatile uint32_t g_boot_ms;
void led_set_state(int state); /* 0 boot,1 setup,2 connected,3 searching,4 error,5 safe,6 ota */
uint32_t now_ms(void);
void app_request_reboot(const char *reason);
void app_clear_boot_counter(void);
