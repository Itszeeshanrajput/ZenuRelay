/* Pure decision logic — no ESP-IDF dependencies, host-tested. Fresh code. */
#include "app.h"

uint32_t logic_crc32_begin(void) { return 0xFFFFFFFFu; }
uint32_t logic_crc32_update(uint32_t crc, const void *data, size_t len)
{
    const uint8_t *p = (const uint8_t *)data;
    for (size_t i = 0; i < len; i++) {
        crc ^= p[i];
        for (int b = 0; b < 8; b++)
            crc = (crc >> 1) ^ (0xEDB88320u & (uint32_t)(-(int32_t)(crc & 1u)));
    }
    return crc;
}
uint32_t logic_crc32_final(uint32_t crc) { return crc ^ 0xFFFFFFFFu; }
uint32_t logic_crc32(const void *data, size_t len)
{
    return logic_crc32_final(logic_crc32_update(logic_crc32_begin(), data, len));
}

bool logic_country_supported(const char *cc)
{
    /* ESP32 regulatory domains we accept; anything else is rejected at the
       API (and sanitised to 01) instead of silently failing in the driver. */
    static const char *ok[] = {
        "01","PK","IN","BD","LK","NP","AE","SA","QA","KW","OM","BH","TR",
        "US","CA","MX","BR","GB","IE","DE","FR","ES","IT","NL","BE","CH",
        "AT","PL","SE","NO","DK","FI","PT","GR","CZ","HU","RO","UA","RU",
        "CN","JP","KR","TW","HK","SG","MY","ID","TH","VN","PH","AU","NZ",
        "ZA","EG","NG","KE","MA","DZ","IL","IR","IQ","AF","UZ","KZ", NULL
    };
    if (!cc || strlen(cc) != 2) return false;
    for (int i = 0; ok[i]; i++) if (strcmp(cc, ok[i]) == 0) return true;
    return false;
}

bool logic_common_password(const char *pw)
{
    static const char *bad[] = {
        "password","password1","password123","12345678","123456789",
        "1234567890","qwerty123","admin123","letmein123","changeme",
        "repeater","wifi1234","internet","pakistan","12341234",
        "11111111","00000000","87654321","abcd1234", NULL
    };
    if (!pw) return true;
    for (int i = 0; bad[i]; i++) {
        const char *a = pw, *b = bad[i];
        while (*a && *b) {
            char ca = *a, cb = *b;
            if (ca >= 'A' && ca <= 'Z') ca = (char)(ca + 32);
            if (ca != cb) break;
            a++; b++;
        }
        if (!*a && !*b) return true;
    }
    return false;
}

bool logic_mac_usable(const uint8_t mac[6])
{
    if (!mac) return false;
    bool allzero = true, allff = true;
    for (int i = 0; i < 6; i++) {
        if (mac[i]) allzero = false;
        if (mac[i] != 0xFF) allff = false;
    }
    if (allzero || allff) return false;
    if (mac[0] & 1) return false; /* multicast */
    return true;
}

bool logic_terminal_disconnect(int reason)
{
    /* Auth/handshake/cipher failures will not fix themselves by waiting
       out the 20 s connect timeout: fail fast and fail over. */
    switch (reason) {
    case 15:  /* 4-way handshake timeout */
    case 18: case 19: case 20: case 21: case 22: case 23: case 24:
    case 202: /* AUTH_FAIL */
    case 204: /* HANDSHAKE_TIMEOUT */
        return true;
    default:
        return false;
    }
}

int logic_utf8_seq_len(const unsigned char *s)
{
    if (!s || !*s) return 0;
    if (*s < 0x80) return 1;
    int n; uint32_t cp, minv;
    if ((*s & 0xE0) == 0xC0) { n = 2; cp = *s & 0x1F; minv = 0x80; }
    else if ((*s & 0xF0) == 0xE0) { n = 3; cp = *s & 0x0F; minv = 0x800; }
    else if ((*s & 0xF8) == 0xF0) { n = 4; cp = *s & 0x07; minv = 0x10000; }
    else return 0;
    for (int i = 1; i < n; i++) {
        if ((s[i] & 0xC0) != 0x80) return 0;
        cp = (cp << 6) | (s[i] & 0x3F);
    }
    if (cp < minv || cp > 0x10FFFF || (cp >= 0xD800 && cp <= 0xDFFF))
        return 0;
    return n;
}

int logic_clamp_int(int v, int lo, int hi) { return v < lo ? lo : (v > hi ? hi : v); }
static int clampi(int v, int lo, int hi) { return logic_clamp_int(v, lo, hi); }

/* ---- v1.3.0 auto-best scoring ----
   Weights (100): measured throughput 28 + measured latency 24 +
   reliability (probe success EWMA) 15 + signal 10 + internet 10 +
   channel/congestion 8 + priority 5; metered -12. Signal alone can
   no longer outvote measured speed: near-slow (-48 dBm, 1.5 Mbps
   seen, 35 ms) ~= 75, far-fast (-76 dBm, 10 Mbps seen, 30 ms) ~= 77,
   and the proven-speed switch rule below removes the margin. */
static int ewma_step(int cur, int sample, int shift)
{
    if (cur < 0) return sample;
    int diff = sample - cur;
    int half = 1 << (shift - 1);
    int step = diff >= 0 ? (diff + half) >> shift
                         : -(((-diff) + half) >> shift);
    if (step == 0 && diff != 0) step = diff > 0 ? 1 : -1;
    return cur + step;
}

void logic_hist_init(uplink_hist_t *h, uint32_t ok_count, uint32_t fail_count)
{
    if (!h) return;
    memset(h, 0, sizeof(*h));
    h->net_rtt_ewma_ms = -1;
    h->gw_rtt_ewma_ms = -1;
    h->success_pct_ewma = -1;
    uint32_t total = ok_count + fail_count;
    if (total > 0) {
        /* Persisted connect history, shrunk toward neutral 60 until
           there is enough of it to trust (full weight at 20). */
        int raw = (int)(ok_count * 100 / total);
        int w = total > 20 ? 20 : (int)total;
        h->success_pct_ewma = (raw * w + 60 * (20 - w)) / 20;
        h->samples = total > 8 ? 8 : total;
    }
}

void logic_hist_probe(uplink_hist_t *h, bool internet_ok,
                      int net_rtt_ms, int gw_rtt_ms)
{
    if (!h) return;
    if (h->success_pct_ewma < 0)
        h->success_pct_ewma = internet_ok ? 85 : 15; /* prior 60 blended */
    else
        h->success_pct_ewma = ewma_step(h->success_pct_ewma,
                                        internet_ok ? 100 : 0, 2);
    h->success_pct_ewma = clampi(h->success_pct_ewma, 0, 100);
    /* v1.5.5: first probe after connect is contaminated by
       association/DHCP/NAT settling (board log: 273 ms seed kept
       score degraded while live RTT was 37 ms). Cap the seed and
       fall fast on better samples; rise slow so one spike cannot
       degrade a good uplink either. */
    if (internet_ok && net_rtt_ms >= 0) {
        int s = clampi(net_rtt_ms, 0, 5000);
        h->net_rtt_ewma_ms = h->net_rtt_ewma_ms < 0
            ? (s > 120 ? 120 : s)
            : ewma_step(h->net_rtt_ewma_ms, s,
                        s < h->net_rtt_ewma_ms ? 1 : 3);
    }
    if (gw_rtt_ms >= 0) {
        int s = clampi(gw_rtt_ms, 0, 5000);
        h->gw_rtt_ewma_ms = h->gw_rtt_ewma_ms < 0
            ? (s > 60 ? 60 : s)
            : ewma_step(h->gw_rtt_ewma_ms, s,
                        s < h->gw_rtt_ewma_ms ? 1 : 3);
    }
    if (h->samples < 1000000) h->samples++;
}

void logic_hist_throughput_at(uplink_hist_t *h, uint32_t observed_kbps,
                              uint32_t now_ms, bool saturated)
{
    if (!h || observed_kbps < 256) return; /* idle/low demand: no info */
    if (observed_kbps > 100000) observed_kbps = 100000;
    if (h->throughput_kbps_ewma == 0) {
        h->throughput_kbps_ewma = observed_kbps;
    } else if (observed_kbps > h->throughput_kbps_ewma) {
        /* Rise fast: observed rate is a lower bound on capacity. */
        h->throughput_kbps_ewma +=
            (observed_kbps - h->throughput_kbps_ewma) / 2;
    } else {
        /* Fall slow: a busy-but-low rate may be demand, not capacity;
           only sustained saturation at a low rate proves slow. */
        h->throughput_kbps_ewma -=
            (h->throughput_kbps_ewma - observed_kbps) / 16;
    }
    h->tp_updated_ms = now_ms;
    /* Saturation only proves a LOW rate is capacity. A fast sample
       clears it; an unsaturated low sample keeps prior proof until
       the EWMA expires (~30 min, caller) or a fast sample lands. */
    if (observed_kbps >= 2048) h->tp_saturated = false;
    else if (saturated) h->tp_saturated = true;
}
void logic_hist_throughput(uplink_hist_t *h, uint32_t observed_kbps)
{
    logic_hist_throughput_at(h, observed_kbps, 0, false);
}

void logic_hist_disconnect(uplink_hist_t *h)
{
    if (!h) return;
    if (h->disconnects < 999) h->disconnects++;
    /* v1.6.2: counter only. The x3/4 success penalty double-counted
       the same failure (probe EWMA + score disconnect penalty) and
       dragged success to 61% on a healthy link. */
}

void logic_hist_decayed(const uplink_hist_t *h, uint32_t age_s,
                        uplink_hist_t *out)
{
    if (!out) return;
    if (!h) { logic_hist_init(out, 0, 0); return; }
    *out = *h;
    int k = (int)(age_s / 21600); /* 6 h half-life, cap 4 */
    if (k > 4) k = 4;
    for (int i = 0; i < k; i++) {
        if (out->success_pct_ewma >= 0)
            out->success_pct_ewma =
                60 + (out->success_pct_ewma - 60) / 2;
        out->disconnects /= 2;
    }
    int kt = (int)(age_s / 43200); /* throughput 12 h half-life */
    if (kt > 3) kt = 3;
    out->throughput_kbps_ewma >>= kt;
    if (out->throughput_kbps_ewma < 128) out->throughput_kbps_ewma = 0;
    if (age_s > 86400) { /* RTT older than a day is not evidence */
        out->net_rtt_ewma_ms = -1;
        out->gw_rtt_ewma_ms = -1;
    }
}

int logic_latency_points(int rtt_ms)
{
    static const int ms[] = {25, 50, 100, 200, 400, 700};
    static const int pts[] = {24, 20, 15, 9, 4, 0};
    if (rtt_ms < 0) return 12; /* unknown: neutral half */
    if (rtt_ms <= ms[0]) return pts[0];
    for (int i = 1; i < 6; i++) {
        if (rtt_ms <= ms[i])
            return pts[i - 1] - (rtt_ms - ms[i - 1]) *
                   (pts[i - 1] - pts[i]) / (ms[i] - ms[i - 1]);
    }
    return 0;
}

int logic_throughput_points(uint32_t kbps)
{
    static const uint32_t k[] = {128, 256, 512, 1024, 2048, 4096,
                                 8192, 16384, 32768};
    static const int pts[] = {1, 3, 5, 7, 11, 15, 19, 23, 28};
    if (kbps == 0) return 11; /* unknown: ~proven 2 Mbps, no more */
    if (kbps <= k[0]) return pts[0];
    for (int i = 1; i < 9; i++) {
        if (kbps <= k[i])
            return pts[i - 1] + (int)(kbps - k[i - 1]) *
                   (pts[i] - pts[i - 1]) / (int)(k[i] - k[i - 1]);
    }
    return 28;
}

int logic_score_ex(const logic_score_input_t *in, logic_score_parts_t *out)
{
    logic_score_parts_t p;
    memset(&p, 0, sizeof(p));
    if (in && in->rssi >= -88) {
        /* signal 0..10: saturates at -58 (nearer is not faster),
           -70 -> 6, -76 -> 4, -88 -> 0 */
        p.signal = in->rssi >= -58 ? 10 :
                   clampi((in->rssi + 88) * 10 / 30, 0, 10);
        /* channel/congestion 0..8 */
        int chan = 5 - clampi(in->neighbours, 0, 10) / 2;
        if (in->channel == 1 || in->channel == 6 || in->channel == 11)
            chan += 1;
        if (in->current_channel > 0 && in->channel == in->current_channel)
            chan += 2; /* no AP channel move for clients */
        p.channel = clampi(chan, 0, 8);
        const uplink_hist_t *h = in->hist;
        int rtt = -1;
        if (h && h->net_rtt_ewma_ms >= 0) rtt = h->net_rtt_ewma_ms;
        else if (h && h->gw_rtt_ewma_ms >= 0) rtt = h->gw_rtt_ewma_ms + 15;
        p.latency = logic_latency_points(rtt);
        p.throughput = logic_throughput_points(
            h ? h->throughput_kbps_ewma : 0);
        /* v1.6.2: observed <2048 without saturation proof is low
           DEMAND, not capacity (555 kbps seen = fw_pps*4 estimate):
           floor at the unknown value 11, never below it. */
        if (h && h->throughput_kbps_ewma > 0 &&
            h->throughput_kbps_ewma < 2048 && !h->tp_saturated &&
            p.throughput < 11)
            p.throughput = 11;
        if (h && h->success_pct_ewma >= 0) {
            int pen = h->disconnects > 2 ? 2 : (int)h->disconnects;
            p.reliability = clampi(
                clampi(h->success_pct_ewma, 0, 100) * 15 / 100 - pen,
                0, 15);
        } else {
            p.reliability = 9; /* unknown: neutral 60% */
        }
        p.internet = in->internet_ok > 0 ? 10 :
                     (in->internet_ok == 0 ? 0 : 5);
        p.priority = clampi(in->priority, 0, 10) / 2;
        p.metered_penalty = in->metered ? 12 : 0;
        p.total = clampi(p.signal + p.channel + p.latency + p.throughput +
                         p.reliability + p.internet + p.priority -
                         p.metered_penalty, 0, 100);
    }
    if (out) *out = p;
    return p.total;
}

/* Legacy wrapper: rtt/loss/history folded into a one-shot history. */
int logic_score(int rssi, int channel, int current_channel, int neighbours,
                int rtt_ms, int loss_pct, int internet_ok, int priority,
                int metered, int history_ok_pct)
{
    uplink_hist_t h;
    logic_hist_init(&h, 0, 0);
    h.net_rtt_ewma_ms = rtt_ms;
    if (loss_pct >= 0)
        h.success_pct_ewma = 100 - clampi(loss_pct, 0, 100);
    else if (history_ok_pct >= 0)
        h.success_pct_ewma = clampi(history_ok_pct, 0, 100);
    logic_score_input_t in = {
        .rssi = rssi, .channel = channel,
        .current_channel = current_channel, .neighbours = neighbours,
        .internet_ok = internet_ok, .priority = priority,
        .metered = metered, .hist = &h,
    };
    return logic_score_ex(&in, NULL);
}

bool logic_should_switch_ex(const logic_score_parts_t *cur,
                            const logic_score_parts_t *cand,
                            bool same_channel, int sensitivity,
                            int dwell_s, bool emergency, bool busy_traffic)
{
    if (!cur || !cand) return false;
    sensitivity = clampi(sensitivity, 0, 2);
    if (emergency) return cand->total > 0;
    if (cand->total <= 0) return false;
    int tp_diff = cand->throughput - cur->throughput;
    /* Proven much faster (~4x observed): no margin, may leave even a
       good-enough uplink. EWMA speed is stable evidence, not a blip,
       so this does not flap; dwell below still applies. */
    bool proven_faster = tp_diff >= 8 && cand->total >= cur->total - 2; /* v1.5.1 */
    int good_enough = sensitivity == 2 ? 84 : 78;
    if (cur->total >= good_enough && !proven_faster) return false;
    int margin = same_channel ? 4 : 5; /* v1.5.1: was 8, trapped weak uplink */
    if (sensitivity == 0) margin += 4;       /* stable */
    if (sensitivity == 2) margin -= 2;       /* fast */
    if (tp_diff >= 11) margin = 0;
    else if (tp_diff >= 8) margin -= 6;
    if (margin < 0) margin = 0;
    if (cand->total < cur->total + margin) return false;
    int min_dwell = logic_min_dwell_s(sensitivity);
    /* v1.3.1: no halving for bad score - that flapped every ~15 s. */
    if (dwell_s < min_dwell) return false;
    if (busy_traffic && cur->total >= 45) return false; /* protect call/game */
    return true;
}

bool logic_should_switch(int cur_score, int cand_score, bool same_channel,
                         int sensitivity, int dwell_s, bool emergency,
                         bool busy_traffic)
{
    logic_score_parts_t cur = { .total = cur_score };
    logic_score_parts_t cand = { .total = cand_score };
    return logic_should_switch_ex(&cur, &cand, same_channel, sensitivity,
                                  dwell_s, emergency, busy_traffic);
}

/* v1.5.3 clearly-better override. Board evidence: UplinkA -64 dBm
   score 74 lat 23 ms vs UplinkB -73 score 64 lat 78 ms, yet boot/stay
   on UplinkB. Candidate scores are deflated vs live (latency/throughput
   EWMA is RAM-only, unknown after reboot), so a >=8 dB signal lead
   with a comparable score, or score +10, must break the 5 min dwell
   early in boot. Anti-flap: >=45 s dwell always, normal 300 s dwell
   after boot window, never leave a good uplink, busy low-rate
   traffic (call/game) still protected unless current is bad. */
bool logic_clearly_better(int cur_score, int cur_rssi,
                          int cand_score, int cand_rssi,
                          int dwell_s, int boot_age_s, bool busy_traffic)
{
    if (cand_score <= 0 || cur_score >= 82) return false;
    if (dwell_s < 45) return false;
    if (boot_age_s >= 180 && dwell_s < 300) return false;
    if (busy_traffic && cur_score >= 62) return false;
    if (cand_score >= cur_score + 10) return true;
    return cand_rssi >= cur_rssi + 8 && cand_score >= cur_score - 5 &&
           cur_score < 78;
}

/* v1.5.4: weak-current re-eval cadence. 0 = no periodic re-eval
   (current strong enough; degraded/idle scans still apply). */
int logic_reeval_interval_s(int cur_rssi, bool low_latency)
{
    if (cur_rssi > -68) return 0;
    if (cur_rssi <= -78 || low_latency) return 180; /* 3 min */
    return 240;                                     /* 4 min */
}

logic_trial_t logic_trial_decision(int cur_score, int cur_rssi,
                                   int cand_score, int cand_rssi,
                                   int dwell_s, int boot_age_s,
                                   bool busy_traffic, int sensitivity,
                                   bool budget_ok, int cooldown_left_s,
                                   bool degraded_measured)
{
    /* v1.6.1 switch trap: weak current (RSSI <=-68) + candidate
       >=4 dB better (was 6) + measured-degraded current may trial.
       Caller gate still applies: no clients, or current proven
       dead via ladder escape (never trial with live clients).
       Anti-flap dwell/budget/cooldown below unchanged. */
    if (cur_rssi > -68 || cur_score >= 82 || !degraded_measured)
        return LOGIC_TRIAL_CUR_GOOD;
    if (cand_score <= 0 || cand_rssi < cur_rssi + 4)
        return LOGIC_TRIAL_NO_6DB;
    /* Trial+rollback bounds the risk, so the score floor is looser
       than clearly-better's -5 (candidate scores are deflated vs
       live: no fresh latency/throughput EWMA), but a candidate
       measured slow/dead/metered must not trial on signal alone. */
    if (cand_score < cur_score - 8 || cand_score < 55)
        return LOGIC_TRIAL_SCORE_FLOOR;
    if (busy_traffic && cur_score >= 62) return LOGIC_TRIAL_BUSY;
    if (cooldown_left_s > 0) return LOGIC_TRIAL_COOLDOWN;
    if (dwell_s < 45) return LOGIC_TRIAL_DWELL; /* absolute floor */
    bool clearly = cand_rssi >= cur_rssi + 8 ||
                   cand_score >= cur_score + 10;
    if (boot_age_s >= 180) {
        /* After the boot window a marginal trial respects the full
           anti-flap dwell; clearly-better may break it to 300 s
           (same rule as logic_clearly_better). In the boot window
           dwell >=45 s is enough: correcting a wrong boot pick
           within ~1 min is the point of the boot re-eval. */
        int need = clearly ? 300 : logic_min_dwell_s(sensitivity);
        if (dwell_s < need) return LOGIC_TRIAL_DWELL;
    }
    if (!budget_ok && !clearly) return LOGIC_TRIAL_BUDGET;
    return LOGIC_TRIAL_OK;
}

bool logic_trial_worse(int prev_score, int prev_rssi,
                       int cur_score, int cur_rssi, bool cur_internet_ok)
{
    if (!cur_internet_ok) return true;
    if (cur_score + 8 < prev_score) return true;
    /* Signal gain evaporated AND score followed it down: the trial
       bought nothing, go back before it becomes the new trap. A
       small score dip alone keeps the trial (anti-flap). */
    return cur_rssi <= prev_rssi - 6 && cur_score < prev_score - 2;
}

/* Boot/candidate ranking: score first, proven throughput, then RSSI.
   Never first-index wins a tie (that trapped boot on uplink[0]). */
bool logic_rank_better(int cand_score, int cand_tp_pts, int cand_rssi,
                       int best_score, int best_tp_pts, int best_rssi)
{
    if (best_score <= 0) return cand_score > 0;
    if (cand_score != best_score) return cand_score > best_score;
    if (cand_tp_pts != best_tp_pts) return cand_tp_pts > best_tp_pts;
    return cand_rssi > best_rssi;
}

bool logic_should_explore(int cur_score, uint32_t cur_throughput_kbps,
                          int cur_latency_ms, int cand_rssi,
                          bool cand_measured, int sensitivity,
                          int dwell_s, bool busy_traffic)
{
    if (cand_measured || cand_rssi < -82) return false;
    bool proven_slow = (cur_throughput_kbps > 0 &&
                        cur_throughput_kbps < 2500) ||
                       cur_latency_ms > 180 || cur_score < 72; /* v1.5.1 degraded band trial, explore2 gates keep anti-flap */
    if (!proven_slow) return false;
    sensitivity = clampi(sensitivity, 0, 2);
    if (dwell_s < logic_min_dwell_s(sensitivity)) return false;
    if (busy_traffic && cur_score >= 62) return false;
    return true;
}

int logic_min_dwell_s(int sensitivity)
{
    return clampi(sensitivity, 0, 2) == 0 ? 600 : 300;
}

/* Emergency (uplink lost / internet dead) may break the 5 min dwell
   only when truly dead for 30 s+. After dwell, 5 s dead is enough. */
bool logic_emergency_switch_allowed(int dwell_s, int dead_s)
{
    if (dead_s >= 30) return true;
    return dwell_s >= 300 && dead_s >= 5;
}

/* Exploration v2: never at boot, never with clients unless degraded
   sustained 3 min, per-candidate cooldown honoured by caller value. */
bool logic_should_explore2(int cur_score, uint32_t cur_throughput_kbps,
                           int cur_latency_ms, int cand_rssi,
                           bool cand_measured, int sensitivity,
                           int dwell_s, bool busy_traffic, int clients,
                           int degraded_s, int boot_age_s,
                           int cooldown_left_s)
{
    if (boot_age_s < 300 || cooldown_left_s > 0) return false;
    if (clients > 0 && degraded_s < 180) return false;
    if (busy_traffic) return false;
    return logic_should_explore(cur_score, cur_throughput_kbps,
                                cur_latency_ms, cand_rssi, cand_measured,
                                sensitivity, dwell_s, false);
}

int logic_failure_cooldown_s(int attempts)
{
    if (attempts < 1) attempts = 1;
    if (attempts > 6) attempts = 6;
    int s = 60 << (attempts - 1); /* 60,120,240,480,960,1920 */
    return s > 1800 ? 1800 : s;
}

/* One failed DNS probe is not dns_failing (v1.3.0 log: internet_ok
   yes, dns_ok no). Only 3 confirmed failures in a row count. */
bool logic_dns_failing(int dns_fail_streak) { return dns_fail_streak >= 3; }

/* v1.5.2: effective DNS to offer clients (host-order addrs, 0=none).
   Upstream DNS direct; if DHCP gave none (late/omitted option, fast
   reconnect) fall back to the upstream gateway, which is the router
   resolver in home networks. NEVER offer none while we have a
   gateway: a lease with no DNS = "connected, no internet" (v1.5.1
   board log: internet_ok yes, dns none, phone dead). */
void logic_dns_effective(uint32_t main_dns, uint32_t backup_dns,
                         uint32_t gateway, uint32_t ap_ip,
                         uint32_t *out_main, uint32_t *out_backup)
{
    /* v1.6.1: never offer the AP IP as DNS (no DNS server runs
       there: lease looks connected, every lookup dies). Any leg
       equal to the AP IP is poison and is dropped, not offered. */
    if (main_dns == ap_ip) main_dns = 0;
    if (backup_dns == ap_ip) backup_dns = 0;
    if (gateway == ap_ip) gateway = 0;
    uint32_t m = main_dns ? main_dns : (backup_dns ? backup_dns : gateway);
    uint32_t b = (backup_dns && backup_dns != m) ? backup_dns : m;
    if (out_main) *out_main = m;
    if (out_backup) *out_backup = b;
}

int logic_brownout_cap_qdbm(bool this_boot, int total_count, uint32_t uptime_s)
{
    if (!this_boot) return 0; /* no cap: clean boot, full legal TX */
    /* v1.5.1: floor 15 dBm (was 13 at count>=8: lifetime count 23
       throttled every brownout boot and killed speed); +1/10min. */
    int cap = total_count >= 3 ? 60 : 64;
    int steps = (int)(uptime_s / 600); /* +1 dBm per 10 min clean */
    if (steps > 4) steps = 4;
    cap += steps * 4;
    return cap > 68 ? 68 : cap; /* never above 17 dBm on brownout boot */
}
bool logic_switch_budget_ok(int switches_last_hour, bool degraded_sustained)
{
    return degraded_sustained || switches_last_hour < 3;
}
int logic_smooth_score(int prev, int raw)
{
    raw = clampi(raw, 0, 100);
    if (prev < 0) return raw;
    int step = (raw - prev) / 4;
    if (step == 0 && raw != prev) step = raw > prev ? 1 : -1;
    return clampi(prev + step, 0, 100);
}

uint32_t logic_degraded_eval(const logic_degraded_input_t *in)
{
    if (!in) return 0;
    uint32_t r = 0;
    if (in->rssi < -82) r |= LOGIC_DEG_RSSI;
    if (in->net_rtt_ewma_ms > 180) r |= LOGIC_DEG_RTT;
    /* v1.6.2: score<72 + any throughput seen false-degraded on low
       demand; throughput degrades only with saturation proof. */
    if (in->score < 50) r |= LOGIC_DEG_SCORE;
    if (in->tp_saturated && in->throughput_kbps_ewma > 0 &&
        in->throughput_kbps_ewma < 2000)
        r |= LOGIC_DEG_TP_SAT;
    /* Seed-only success cannot degrade: need >=6 real samples. */
    if (in->samples >= 6 && in->success_pct >= 0 &&
        in->success_pct < 70)
        r |= LOGIC_DEG_SUCCESS;
    return r;
}
bool logic_saturation_proof(int fw_pps, int sustained_s,
                            int rtt_ms, int baseline_rtt_ms)
{
    if (fw_pps < 120 || sustained_s < 10) return false;
    if (rtt_ms < 150) return false;
    if (baseline_rtt_ms < 0) baseline_rtt_ms = 50;
    return rtt_ms >= baseline_rtt_ms + 80;
}
bool logic_degraded_ex(int score, int rssi, int net_rtt_ewma_ms,
                       uint32_t throughput_kbps_ewma, int success_pct)
{
    /* Legacy wrapper: no saturation/sample evidence, so throughput
       and success alone cannot degrade through this path. */
    logic_degraded_input_t in = {
        .score = score, .rssi = rssi,
        .net_rtt_ewma_ms = net_rtt_ewma_ms,
        .throughput_kbps_ewma = throughput_kbps_ewma,
        .success_pct = success_pct,
    };
    return logic_degraded_eval(&in) != 0;
}

uint32_t logic_backoff_ms(int attempt, uint32_t jitter_seed)
{
    if (attempt < 0) attempt = 0;
    if (attempt > 8) attempt = 8;
    uint32_t base = 1000u << attempt;        /* 1s .. 256s */
    if (base > 300000u) base = 300000u;
    uint32_t jitter = (jitter_seed * 2654435761u) >> 16;
    return base / 2 + (jitter % (base / 2 + 1));
}

bool logic_subnet_conflict(uint32_t ap_ip, uint32_t sta_ip, uint32_t sta_mask)
{
    if (sta_ip == 0 || sta_mask == 0) return false;
    return (ap_ip & sta_mask) == (sta_ip & sta_mask);
}

uint32_t logic_ap_ip_host_order(int encoded_subnet)
{
    if (encoded_subnet == 0) return (10u << 24) | (77u << 16) | 1u;
    if (encoded_subnet == 255) return (172u << 24) | (31u << 16) | 1u;
    if (encoded_subnet < 1 || encoded_subnet > 254) encoded_subnet = 8;
    return (192u << 24) | (168u << 16) | ((uint32_t)encoded_subnet << 8) | 1u;
}

bool logic_portal_allowed(bool configured, bool portal_from_uplink,
                          uint32_t peer_ip, uint32_t ap_ip,
                          uint32_t cfg_ap_ip)
{
    /* v1.1.1: interface gate REMOVED. It locked out real AP clients
       (subnet move / stale lease / peer outside AP /24) even though
       the admin login already protects the portal. No lockout path. */
    (void)configured; (void)portal_from_uplink; (void)peer_ip;
    (void)ap_ip; (void)cfg_ap_ip;
    return true;
}

int logic_pick_subnet_octet(int preferred, uint32_t sta_ip, uint32_t sta_mask)
{
    static const int candidates[] = {8, 9, 10, 88, 99, 77, 66, 55, 0, 255};
    if (preferred < 0 || preferred > 255) preferred = 8;
    if (!logic_subnet_conflict(logic_ap_ip_host_order(preferred), sta_ip, sta_mask))
        return preferred;
    for (size_t i = 0; i < sizeof(candidates) / sizeof(candidates[0]); i++) {
        if (!logic_subnet_conflict(logic_ap_ip_host_order(candidates[i]), sta_ip, sta_mask))
            return candidates[i];
    }
    return preferred; /* all private candidates conflict: keep portal reachable, warn in log */
}

bool logic_setup_complete(bool configured_flag, bool admin_hash_present,
                          bool ap_password_present)
{
    return configured_flag && admin_hash_present && ap_password_present;
}

/* ---- v1.2.0 pure helpers ---- */
int logic_congestion_weight(int rssi, int chan_delta)
{
    static const int overlap[5] = {16, 12, 9, 6, 3}; /* delta 0..4 */
    if (chan_delta < 0) chan_delta = -chan_delta;
    if (chan_delta >= 5) return 0; /* 1/6/11 spacing: no overlap */
    int strength = clampi(rssi + 90, 0, 45); /* -90..-45 -> 0..45 */
    return strength * overlap[chan_delta] / 16;
}

int logic_best_channel_1611(const int congestion[15])
{
    static const int chs[3] = {1, 6, 11};
    int best = 1;
    for (int i = 1; i < 3; i++)
        if (congestion[chs[i]] < congestion[best]) best = chs[i];
    return best;
}

bool logic_auto_ht40_allowed(bool ht20_only, int rssi, bool secondary_clean)
{
    /* v1.6.1: HT40 permanently off, both legs, any RSSI/settings.
       esp_wifi_set_bandwidth(AP) restarts the SoftAP and drops the
       STA (reason 8) - the proven v1.5.5/v1.6.0 drop cause. HT20
       is set once before esp_wifi_start and never changed. */
    (void)ht20_only; (void)rssi; (void)secondary_clean;
    return false;
}

bool logic_degraded(int score, int rssi)
{
    /* v1.3.0: RSSI -76 with proven speed is fine; measured quality
       decides. wifi_mgr uses logic_degraded_ex (adds RTT/speed). */
    return score < 72 || rssi < -82;
}

bool logic_schema_preserve(uint32_t schema, bool crc_ok)
{
    /* Future/unknown schema with intact CRC: preserve setup, clamp
       fields in sanitize. Only corrupt (CRC fail) or schema 0 wipes. */
    return crc_ok && schema >= 1;
}

int logic_secondary_channel(int primary, int second)
{
    if (primary < 1 || primary > 14) return 0;
    if (second == 1) return primary + 4 <= 14 ? primary + 4 : 0;
    if (second == 2) return primary - 4 >= 1 ? primary - 4 : 0;
    return 0;
}

static bool parse_version(const char *s, int parts[4])
{
    if (!s || !*s) return false;
    if (*s == 'v' || *s == 'V') s++;
    for (int i = 0; i < 4; i++) parts[i] = 0;
    int idx = 0;
    bool any = false;
    while (*s && idx < 4) {
        if (*s < '0' || *s > '9') return false;
        int v = 0;
        while (*s >= '0' && *s <= '9') {
            v = v * 10 + (*s - '0');
            if (v > 100000) return false;
            s++;
            any = true;
        }
        parts[idx++] = v;
        if (*s == '.') { s++; continue; }
        break;
    }
    return any && idx >= 1 && (*s == 0 || *s == '-' || *s == '+' || *s == ' ');
}

bool logic_version_at_least(const char *candidate, const char *current)
{
    int c[4], cur[4];
    if (!parse_version(candidate, c) || !parse_version(current, cur)) return false;
    for (int i = 0; i < 4; i++) {
        if (c[i] != cur[i]) return c[i] > cur[i];
    }
    return true;
}

bool logic_valid_ssid(const char *s)
{
    if (!s) return false;
    size_t n = strlen(s);
    return n >= 1 && n <= 32;
}

bool logic_valid_password(const char *s)
{
    if (!s) return false;
    size_t n = strlen(s);
    return n == 0 || (n >= 8 && n <= 63);
}

/* ---- SHA-256 (FIPS 180-4), own implementation, host-tested ---- */
static const uint32_t SHA_K[64] = {
    0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
    0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
    0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
    0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
    0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
    0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
    0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
    0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2
};
#define ROR(x,n) (((x) >> (n)) | ((x) << (32 - (n))))
static void sha256_block(sha256_ctx_t *c, const uint8_t *p)
{
    uint32_t w[64];
    for (int i = 0; i < 16; i++)
        w[i] = ((uint32_t)p[i*4] << 24) | ((uint32_t)p[i*4+1] << 16) |
               ((uint32_t)p[i*4+2] << 8) | p[i*4+3];
    for (int i = 16; i < 64; i++) {
        uint32_t s0 = ROR(w[i-15],7) ^ ROR(w[i-15],18) ^ (w[i-15] >> 3);
        uint32_t s1 = ROR(w[i-2],17) ^ ROR(w[i-2],19) ^ (w[i-2] >> 10);
        w[i] = w[i-16] + s0 + w[i-7] + s1;
    }
    uint32_t a=c->h[0],b=c->h[1],cc=c->h[2],d=c->h[3],e=c->h[4],f=c->h[5],g=c->h[6],h=c->h[7];
    for (int i = 0; i < 64; i++) {
        uint32_t S1 = ROR(e,6) ^ ROR(e,11) ^ ROR(e,25);
        uint32_t ch = (e & f) ^ (~e & g);
        uint32_t t1 = h + S1 + ch + SHA_K[i] + w[i];
        uint32_t S0 = ROR(a,2) ^ ROR(a,13) ^ ROR(a,22);
        uint32_t maj = (a & b) ^ (a & cc) ^ (b & cc);
        uint32_t t2 = S0 + maj;
        h=g; g=f; f=e; e=d+t1; d=cc; cc=b; b=a; a=t1+t2;
    }
    c->h[0]+=a; c->h[1]+=b; c->h[2]+=cc; c->h[3]+=d;
    c->h[4]+=e; c->h[5]+=f; c->h[6]+=g; c->h[7]+=h;
}
void logic_sha256_init(sha256_ctx_t *c)
{
    c->h[0]=0x6a09e667; c->h[1]=0xbb67ae85; c->h[2]=0x3c6ef372; c->h[3]=0xa54ff53a;
    c->h[4]=0x510e527f; c->h[5]=0x9b05688c; c->h[6]=0x1f83d9ab; c->h[7]=0x5be0cd19;
    c->len = 0; c->buflen = 0;
}
void logic_sha256_update(sha256_ctx_t *c, const void *data, size_t len)
{
    const uint8_t *p = (const uint8_t *)data;
    c->len += len;
    while (len) {
        size_t take = 64 - c->buflen;
        if (take > len) take = len;
        memcpy(c->buf + c->buflen, p, take);
        c->buflen += take; p += take; len -= take;
        if (c->buflen == 64) { sha256_block(c, c->buf); c->buflen = 0; }
    }
}
void logic_sha256_final(sha256_ctx_t *c, uint8_t out[32])
{
    uint64_t bits = c->len * 8;
    uint8_t pad = 0x80;
    logic_sha256_update(c, &pad, 1);
    uint8_t zero = 0;
    while (c->buflen != 56) logic_sha256_update(c, &zero, 1);
    uint8_t lenbuf[8];
    for (int i = 0; i < 8; i++) lenbuf[i] = (uint8_t)(bits >> (56 - i * 8));
    /* feed length without counting it */
    for (int i = 0; i < 8; i++) {
        c->buf[c->buflen++] = lenbuf[i];
        if (c->buflen == 64) { sha256_block(c, c->buf); c->buflen = 0; }
    }
    for (int i = 0; i < 8; i++) {
        out[i*4] = c->h[i] >> 24; out[i*4+1] = c->h[i] >> 16;
        out[i*4+2] = c->h[i] >> 8; out[i*4+3] = c->h[i];
    }
}
void logic_sha256(const void *data, size_t len, uint8_t out[32])
{
    sha256_ctx_t c;
    logic_sha256_init(&c);
    logic_sha256_update(&c, data, len);
    logic_sha256_final(&c, out);
}

/* ---- v1.5.5: opportunistic-switch gate + client-path decision ----
   Board evidence 2026-12-30: after 13 h stable on UplinkA
   (-63/77), one volatile live-score dip let the better_uplink
   branch switch to weaker UplinkB (-70 scan, -78 associated),
   board probes then passed while the phone had no internet and
   nothing escaped. These pure decisions are host-replayed. */
bool logic_weaker_blocked(int cur_rssi, int cand_rssi,
                          int tp_points_diff, int cand_hist_age_s)
{
    if (cand_rssi >= cur_rssi - 3) return false;
    /* Far-fast exception only on FRESH proven throughput. */
    if (tp_points_diff >= 8 && cand_hist_age_s >= 0 &&
        cand_hist_age_s < 3600)
        return false;
    return true;
}

logic_client_path_t logic_client_path_decision(
    const logic_client_path_input_t *in)
{
    if (!in) return LOGIC_CP_OK;
    /* v1.6.2 conservative logic (travelmate/esp32_nat_router: stay
       put, long debounce, gateway check anti-false-positive).
       SOFT evidence (stall burst-then-idle, lease stale/epoch,
       client churn) is advisory only: log+probe in the caller,
       NEVER lease repair / DNS change / DHCP renew / reconnect /
       switch while board net+DNS are healthy. Phone silence after
       a burst is buffering/sleep, not a dead path (v1.6.1 latched
       stall at 157..444 s, lease-repaired, ping-ponged uplinks).
       Disruptive action needs corroboration: repeated probe/DNS/
       gateway failure (streak>=3, gw+dns>=2) or structural
       breakage (!ap_up/!dhcp_offer/!nat/!dns_offer). */
    bool structural_bad = !in->ap_up || !in->dhcp_offer_ok ||
        !in->nat_ok || !in->dns_offer_ok;
    bool board_healthy = in->board_internet_ok && in->board_dns_ok;
    bool dns_corroborated = (in->dns_failing || in->gw_dns_dead ||
                             in->dns_fail_streak >= 3 ||
                             in->gw_dns_fail_streak >= 2) &&
                            !in->board_dns_ok;
    bool probe_corroborated = in->probe_fail_streak >= 3 &&
                              !board_healthy;
    if (!structural_bad && !dns_corroborated && !probe_corroborated)
        return LOGIC_CP_OK; /* soft evidence: advisory only */
    if (in->repair_stage == 0) return LOGIC_CP_REPAIR;
    if (in->since_repair_s < 8) return LOGIC_CP_WAIT;
    if (in->pinned) return LOGIC_CP_REPAIR; /* ladder cycles, never move, never no-op */
    if (in->prev_available || in->other_available)
        return LOGIC_CP_ESCAPE_BEST;
    return LOGIC_CP_REPAIR; /* single uplink: keep repairing/reconnecting */
}

bool logic_channel_advice_needed(int cong_cur, int cong_best)
{
    /* Imperative router advice only with real crowding evidence:
       ~one strong co-channel neighbour and a clearly better home. */
    return cong_cur >= 25 && cong_best <= cong_cur - 15;
}

/* ---- v1.6.0 event-driven non-disruptive health ---- */
logic_fault_t logic_classify_fault(const logic_fault_input_t *in)
{
    if (!in) return LOGIC_FAULT_HEALTHY;
    if (!in->sta_connected) return LOGIC_FAULT_UPLINK_LOST;
    if (!in->sta_has_ip) return LOGIC_FAULT_DHCP_DEAD;
    bool dns_dead = !in->dns_ok && in->dns_fail_streak >= 2;
    if (in->captive && !in->net_ok) return LOGIC_FAULT_CAPTIVE;
    if (!in->net_ok && !in->gw_ok && dns_dead)
        return LOGIC_FAULT_GATEWAY_DEAD;
    if (!in->net_ok && in->dns_ok && in->gw_ok && in->traffic_flowing)
        return LOGIC_FAULT_HEALTHY; /* probe target blocked, path alive */
    if (!in->net_ok) return LOGIC_FAULT_WAN_DEAD;
    /* Board TCP ok from here: DNS dead is still phone-dead. */
    if (dns_dead) return LOGIC_FAULT_DNS_DEAD;
    if (in->client_path_bad) return LOGIC_FAULT_CLIENT_PATH_DEAD;
    if (!in->gw_ok && in->dns_ok && in->traffic_flowing)
        return LOGIC_FAULT_ICMP_BLOCKED; /* router blocks ping only */
    if (!in->gw_ok && in->clients > 0 && !in->traffic_flowing &&
        in->dns_fail_streak >= 1)
        return LOGIC_FAULT_DNS_DEAD; /* gw -1 + DNS failing: fault */
    return LOGIC_FAULT_HEALTHY;
}
const char *logic_fault_name(logic_fault_t f)
{
    switch (f) {
    case LOGIC_FAULT_HEALTHY: return "healthy";
    case LOGIC_FAULT_ICMP_BLOCKED: return "icmp_blocked";
    case LOGIC_FAULT_DNS_DEAD: return "dns_dead";
    case LOGIC_FAULT_WAN_DEAD: return "wan_dead";
    case LOGIC_FAULT_GATEWAY_DEAD: return "gateway_dead";
    case LOGIC_FAULT_CLIENT_PATH_DEAD: return "client_path_dead";
    case LOGIC_FAULT_CAPTIVE: return "captive";
    case LOGIC_FAULT_UPLINK_LOST: return "uplink_lost";
    case LOGIC_FAULT_DHCP_DEAD: return "dhcp_dead";
    }
    return "healthy";
}
bool logic_fault_is_dead(logic_fault_t f)
{
    return f == LOGIC_FAULT_DNS_DEAD || f == LOGIC_FAULT_WAN_DEAD ||
           f == LOGIC_FAULT_GATEWAY_DEAD ||
           f == LOGIC_FAULT_CLIENT_PATH_DEAD ||
           f == LOGIC_FAULT_UPLINK_LOST || f == LOGIC_FAULT_DHCP_DEAD;
}
bool logic_bw_change_allowed(bool want40, bool applied40, int clients,
                             int since_change_s, int idle_no_client_s,
                             bool epoch_start)
{
    /* v1.6.1: no runtime bandwidth change at all. Epoch-start,
       got-IP, idle and settings bypasses are all removed. */
    (void)want40; (void)applied40; (void)clients;
    (void)since_change_s; (void)idle_no_client_s; (void)epoch_start;
    return false;
}
bool logic_scan_allowed(int clients, int client_seen_age_s,
                        bool user_requested, bool connecting,
                        bool setup_mode)
{
    if (connecting) return false;
    if (setup_mode && user_requested) return true;
    if (clients > 0) return false; /* dead uplink is no bypass */
    if (!user_requested && client_seen_age_s >= 0 &&
        client_seen_age_s < 300)
        return false; /* client seen in last 5 min: no auto scan */
    return true;
}
bool logic_auto_scan_allowed(int clients, int client_seen_age_s,
                             bool connecting)
{
    return logic_scan_allowed(clients, client_seen_age_s, false,
                              connecting, false);
}
bool logic_opportunistic_switch_allowed(int clients, bool uplink_dead)
{
    /* Better/trial/explore/roam while someone is using a live uplink
       is exactly the disruptive check the user banned. Dead escape
       is not opportunistic and does not use this gate. */
    return clients <= 0 && !uplink_dead;
}
uint16_t logic_counter_delta_u16(uint16_t now, uint16_t prev)
{
    return (uint16_t)(now - prev); /* wrap-safe packet delta */
}
bool logic_stall_detected(int sustained_peak_pps, int current_fw_pps,
                          int since_last_fw_ms, int clients,
                          bool sta_has_ip)
{
    /* Current evidence only: sustained flowing peak, forwarded
       rate now exactly 0, and no forwarded packet for 1.5 s.
       A stale completed window can no longer fire this. */
    return clients > 0 && sta_has_ip && sustained_peak_pps >= 20 &&
           current_fw_pps == 0 && since_last_fw_ms >= 1500;
}
logic_stall_t logic_stall_decision(const logic_stall_input_t *in)
{
    if (!in) return LOGIC_STALL_NONE;
    if (!logic_stall_detected(in->sustained_peak_pps,
                              in->current_fw_pps,
                              in->since_last_fw_ms, in->clients,
                              in->sta_has_ip))
        return LOGIC_STALL_NONE;
    /* Healthy board net+DNS vetoes the fault: burst-then-idle is
       expected phone behaviour. Advisory = log + probe only. */
    if (in->board_net_ok && in->board_dns_ok && !in->structural_bad)
        return LOGIC_STALL_ADVISORY;
    if (in->structural_bad || in->probe_fail_streak >= 3 ||
        in->gw_dns_fail_streak >= 2 ||
        (in->dns_fail_streak >= 3 && !in->board_dns_ok))
        return LOGIC_STALL_FAULT;
    return LOGIC_STALL_ADVISORY; /* uncorroborated: probe to prove */
}
bool logic_fault_fast_escape(logic_fault_t f)
{
    return f == LOGIC_FAULT_WAN_DEAD ||
           f == LOGIC_FAULT_GATEWAY_DEAD ||
           f == LOGIC_FAULT_UPLINK_LOST ||
           f == LOGIC_FAULT_DHCP_DEAD;
}
bool logic_ladder_cap_blocks(logic_fault_t f)
{
    /* Cap-hit backoffs instead of skipping toward switch, except
       fast-escape faults where waiting strands the phone. */
    return logic_fault_is_dead(f) && !logic_fault_fast_escape(f);
}
bool logic_probe_defer_allowed(bool traffic_flowing, int defer_age_s)
{
    /* Passive forwarded traffic is proof, but deferral is capped:
       a lightweight probe at least every 15 s, never forever. */
    return traffic_flowing && defer_age_s < 15;
}
int logic_probe_interval_ms(int clients, int fw_pps)
{
    if (clients > 0 && fw_pps >= 8) return 3000; /* busy: max /3 s */
    if (clients > 0) return 500;
    return 5000;
}
logic_probe_verdict_t logic_probe_verdict(bool net_ok, bool net_unknown,
    bool dns_ok, bool dns_unknown, bool gw_ok, bool traffic_flowing)
{
    /* A local socket() failure proves nothing about the internet:
       that leg is unknown. One proven leg (DNS answer or TCP)
       carries the bundle; both unknown = inconclusive, no streak. */
    if (net_unknown && dns_unknown) return LOGIC_PROBE_INCONCLUSIVE;
    if (net_ok && dns_ok) return LOGIC_PROBE_OK;
    if (net_unknown && dns_ok) return LOGIC_PROBE_OK;
    if (dns_unknown && net_ok) return LOGIC_PROBE_OK;
    if (!net_ok && !net_unknown && dns_ok && gw_ok && traffic_flowing)
        return LOGIC_PROBE_OK; /* probe target blocked, path alive */
    return LOGIC_PROBE_FAIL;
}
bool logic_confirm_cleared(int consecutive_ok_passes, bool was_dead)
{
    return was_dead ? consecutive_ok_passes >= 2
                    : consecutive_ok_passes >= 1;
}
int logic_dead_declare_streak(int clients, int fw_pps)
{
    if (clients <= 0) return 3;
    /* v1.6.3 feel-tuned: traffic actively flowing (fw>=8, the
       busy_traffic threshold) and every probe leg failing means
       the user is feeling it NOW: declare fast, 3 fails. Light
       traffic: 5. Idle fw=0: 7, waiting hurts nobody and a fade
       must never switch. */
    if (fw_pps >= 8) return 3;
    return fw_pps > 0 ? 5 : 7;
}
int logic_dead_confirm_spacing_ms(int clients, int fw_pps)
{
    if (clients <= 0) return 500;
    return fw_pps >= 8 ? 1000 : 2500; /* busy ~3-4 s, idle ~15 s */
}
bool logic_dead_declared(int fail_streak, int clients, int fw_pps)
{
    return fail_streak >= logic_dead_declare_streak(clients, fw_pps);
}
bool logic_recovery_log_allowed(bool declared_dead)
{
    return declared_dead;
}
bool logic_client_path_ok(bool ap_up, bool dhcp_offer_ok, bool nat_ok,
    bool dns_offer_ok, bool dns_ok, bool fault_dead, int clients,
    int nat_active, bool fw_recent_proof, bool lease_fresh)
{
    if (!ap_up || !dhcp_offer_ok || !nat_ok || !dns_offer_ok ||
        !dns_ok || fault_dead || clients <= 0)
        return false;
    return (nat_active > 0 || fw_recent_proof) && lease_fresh;
}
bool logic_captive_expired(int captive_age_s)
{
    return captive_age_s >= 90; /* captive never suppresses forever */
}
int logic_fault_score_cap(int score, logic_fault_t f)
{
    score = clampi(score, 0, 100);
    if (logic_fault_is_dead(f) || f == LOGIC_FAULT_CAPTIVE)
        return score > 49 ? 49 : score; /* never 76-while-dead */
    return score;
}
int logic_ladder_next(logic_fault_t f, uint32_t done_mask, bool pinned,
                      bool other_available)
{
    if (!logic_fault_is_dead(f) && f != LOGIC_FAULT_CAPTIVE) return 0;
    /* Entry point by class; stages that cannot help are skipped,
       order never changes. */
    /* Fast path: WAN/gateway dead with another uplink = switch
       first (1.5-2.8s same-channel); DNS/client repair in place
       first, then escape. No candidate/pinned: same-uplink stages. */
    static const int dns_seq[]    = {1, 5, 3, 2, 4, 6, 7};
    static const int client_seq[] = {2, 1, 5, 3, 4, 6, 7};
    static const int wan_seq[]    = {5, 3, 4, 6, 7};
    static const int wan_solo[]   = {3, 4, 6, 7};
    static const int lost_seq[]   = {4, 5, 7};
    const int *seq = (other_available && !pinned) ? wan_seq : wan_solo;
    int n = (other_available && !pinned) ? 5 : 4;
    if (f == LOGIC_FAULT_DNS_DEAD || f == LOGIC_FAULT_CAPTIVE) {
        seq = dns_seq; n = 7;
    } else if (f == LOGIC_FAULT_CLIENT_PATH_DEAD) {
        seq = client_seq; n = 7;
    } else if (f == LOGIC_FAULT_UPLINK_LOST ||
               f == LOGIC_FAULT_DHCP_DEAD) {
        seq = lost_seq; n = 3;
    }
    for (int i = 0; i < n; i++) {
        int st = seq[i];
        if (done_mask & (1u << st)) continue;
        if (st == 5 && (pinned || !other_available)) continue;
        if (st == 6 && f == LOGIC_FAULT_WAN_DEAD) continue;
        return st;
    }
    return 7; /* exhausted: bounded backoff, then re-enter */
}

/* ---- v1.6.4 cached lease + bounded escape (pure decisions) ---- */
/* Optimistic static lease usable only for the exact BSSID it was
   earned on, with sane IP/mask/gateway (gateway inside subnet,
   IP != gateway, not network/broadcast), age < min(lease/2, 4 h).
   lease_s unknown (0) = assume 8 h, so the 4 h cap governs. */
bool logic_lease_cache_usable(bool bssid_match, uint32_t ip_host,
                              uint32_t mask_host, uint32_t gw_host,
                              uint32_t age_s, uint32_t lease_s)
{
    if (!bssid_match || !ip_host || !gw_host || ip_host == gw_host)
        return false;
    if (!mask_host || ((~mask_host) & (~mask_host + 1)) != 0)
        return false; /* mask must be contiguous ones then zeros */
    if ((ip_host & mask_host) != (gw_host & mask_host)) return false;
    uint32_t host = ip_host & ~mask_host;
    if (host == 0 || host == ~mask_host) return false;
    uint32_t limit = lease_s ? lease_s / 2 : 14400;
    if (limit > 14400) limit = 14400; /* 4 h cap */
    return age_s < limit;
}
/* Hopeless escape candidate: RSSI <= -85 is last resort only.
   Unknown RSSI (-100 sentinel, never seen) counts hopeless too.
   Last-good is never hopeless: returning there beats wandering. */
bool logic_escape_hopeless(int rssi, bool is_last_good)
{
    if (is_last_good) return false;
    return rssi <= -85;
}
/* Escape candidate allowed in a pass. Pass 0: viable + not cooled
   + not dhcp-dead-cooled. Pass 1: cooldown ignored (fast escape)
   but hopeless/dhcp-dead still skipped. Pass 2: anything (no
   other path exists). Last-good allowed in every pass. */
bool logic_escape_candidate_allowed(int pass, int rssi, bool is_last_good,
                                    bool cooled, bool dhcp_dead_cooled)
{
    if (pass >= 2) return true;
    if (logic_escape_hopeless(rssi, is_last_good)) return false;
    if (dhcp_dead_cooled && !is_last_good) return false;
    if (pass == 0 && cooled && !is_last_good) return false;
    return true;
}
/* Bounded escape: after 15 s of wandering, only last-good (or
   backoff) -- board pattern was ~40 s H->UplinkC->UplinkA. */
bool logic_escape_bound_exceeded(uint32_t episode_elapsed_ms)
{
    return episode_elapsed_ms >= 15000;
}
/* Optimistic lease renewal due: re-acquire via DORA at 2 h when
   no clients (invisible), hard deadline 4 h regardless. */
bool logic_lease_renewal_due(uint32_t age_s, int clients)
{
    if (age_s >= 14400) return true;
    return age_s >= 7200 && clients <= 0;
}
