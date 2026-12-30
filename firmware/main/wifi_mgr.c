/* Multi-uplink WiFi manager: AP invariant, STA scoring/switching, probes.
 * Fresh code written for this project. Single radio: AP channel follows STA. */
#include "app.h"
#include "esp_event.h"
#include "esp_log.h"
#include "esp_netif.h"
#include "esp_wifi.h"
#include "esp_mac.h"
#include "esp_random.h"
#include "esp_timer.h"
#include "esp_heap_caps.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "lwip/sockets.h"
#include "lwip/netdb.h"
#include "lwip/stats.h"
#include "lwip/lwip_napt.h"
#include "lwip/etharp.h"
#include "lwip/netif.h"
#include "esp_netif_net_stack.h"
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <arpa/inet.h>

static const char *TAG = "wifi_mgr";
#define SCAN_MAX 40 /* v1.5.5: 24 truncated crowded scans, saved AP missed */

static esp_netif_t *s_ap_netif, *s_sta_netif;
static wifi_status_t s_st;
static int s_connecting = -1;
static int s_previous = -1;
static uint32_t s_connect_started_ms;
static uint32_t s_last_switch_ms;
static uint32_t s_cooldown_until[MAX_UPLINKS];
static int s_attempts[MAX_UPLINKS];
static int s_temp_pin = -1;
static uint32_t s_temp_pin_until_ms; /* use_now temp pin: 60 min expiry */
static bool s_rollback_done;
static volatile bool s_sta_connected_evt;
static volatile bool s_sta_got_ip_evt;
static volatile bool s_sta_got_ip_pending; /* every GOT_IP, incl. IP change w/o disconnect */
static volatile bool s_connect_failed_evt; /* set_config/connect API failure */
static volatile int s_last_disconnect_reason;
static volatile uint32_t s_disconnect_evt_ms;
static bool s_connect_bssid_pinned;
static bool s_unpinned_retry_done;
static int s_hist_idx[4] = {-1,-1,-1,-1}; /* ping-pong detection */
static uint32_t s_hist_ms[4];
static uint32_t s_disconnected_since_ms;
static uint32_t s_connected_no_ip_since_ms;
static int s_probe_fail_streak;
static int s_streak_fw_pps; /* fw at streak start: busy stays busy
                               even as forwarding collapses mid-dead */
static uint32_t s_last_probe_ms, s_last_scan_ms;
static wifi_ap_record_t s_scan[SCAN_MAX];
static int s_scan_count;
static uint32_t s_scan_done_ms;
static volatile bool s_scan_running;
static uint32_t s_scan_started_ms;
static uint32_t s_scan_generation;
static char s_scan_state[12] = "idle"; /* idle|running|done|error */
static char s_scan_error[48];
static bool s_scan_requested, s_scan_full;
static int s_use_now_request = -1;
static volatile uint32_t s_heartbeat;
static volatile bool s_blocked_client_evt;
/* v1.5.0 drop forensics: event task only records, manager logs */
static volatile bool s_sta_drop_evt;
static volatile int s_sta_drop_rssi;
static volatile bool s_ap_client_drop_evt;
static volatile int s_ap_client_drop_reason;
static uint32_t s_drop_log_ms; static int s_drop_log_reason; static int s_drop_coalesced;

/* v1.5.0 switch budget: last 8 opportunistic switch times */
static uint32_t s_budget_ms[8]; static int s_budget_head;
/* v1.5.0 cached successful BSSID per uplink (RAM only) */
static uint8_t s_cache_bssid[MAX_UPLINKS][6];
static uint32_t s_cache_bssid_ms[MAX_UPLINKS];
/* v1.6.4 optimistic cached lease per uplink (RAM only, no config
   schema change): IP/mask/gw/DNS earned by real DHCP on that exact
   BSSID, re-applied static on switch so GOT_IP is immediate and
   the router's ~2.2 s DHCP ping-check is skipped. Validated by
   gateway ARP + probe; fallback DORA on failure. */
typedef struct {
    bool valid;
    uint8_t bssid[6];
    uint32_t ip, mask, gw, dns, dns2; /* network byte order */
    uint8_t gw_mac[6];
    bool gw_mac_valid;
    uint32_t saved_ms;
} lease_cache_t;
static lease_cache_t s_lease[MAX_UPLINKS];
static int s_optimistic_idx = -1; /* static cached lease in use */
static uint32_t s_optimistic_validate_until_ms;
static bool s_optimistic_validated;
static int s_last_good_idx = -1;  /* last uplink with proven internet */
static uint32_t s_dhcp_dead_until[MAX_UPLINKS];
static uint32_t s_escape_episode_start_ms;
static bool s_dhcpc_kick_done;    /* one dhcpc_start per attempt */
static bool s_wifi_started;
static bool s_nat_ok;
static bool s_dhcp_dns_valid;
static bool s_dhcp_dns_offer_enabled; /* OFFER_DNS flag actually on */
static char s_dns_override[16];      /* adopted alt resolver (v1.6.1) */
static char s_dns_override_src[16];  /* upstream main at adoption */
static bool s_dhcp_offer_applied; /* OFFER_ROUTER+OFFER_DNS set while dhcps stopped */
static char s_dns_offered[16];
static char s_dns2_offered[16];
static uint32_t s_last_sta_ip_host;
static uint32_t s_last_gateway_host;
static int s_last_nat_uplink = -2;
static uint32_t s_last_ap_host;
static uint32_t s_last_scan_request_ms;
static uint32_t s_last_history_save_ms;
static uint32_t s_last_lease_ms;
static portMUX_TYPE s_client_mux = portMUX_INITIALIZER_UNLOCKED;
/* v1.2.0 automation state */
static uint32_t s_last_degraded_scan_ms;
static uint32_t s_last_roam_ms;
static uint32_t s_dead_since_ms;      /* first internet probe failure */
static int s_dead_confirm_stage;      /* 0=await +2s, 1=await +4s, 2=dead */
static bool s_probe_due;              /* probe immediately (post-switch) */
static bool s_eval_due;               /* evaluate right after a scan */
static int s_validate_idx = -1;       /* post-switch validation target */
static int s_validate_prev = -1;      /* rollback target if validation fails */
static uint32_t s_validate_until_ms;
/* v1.6.1: HT20 permanent, set before start; no BW state machine */
static bool s_protocol_applied;
static uint8_t s_current_bssid[6];
static char s_channel_advice[96] = "scan to check channel crowding";
static int s_tx_reported_qdbm = -1;   /* faultlog TX cap once per value */
/* v1.3.0 auto-best history: RAM EWMA per uplink (success seeded from
   persisted ok/fail counts, no config-schema change). SSID-tagged so
   editing a slot to a different network resets its history. */
static uplink_hist_t s_hist[MAX_UPLINKS];
static char s_hist_ssid[MAX_UPLINKS][33];
static uint32_t s_hist_updated_ms[MAX_UPLINKS];
static uint32_t s_last_explore_ms[MAX_UPLINKS]; /* per-candidate 6 h (gentle) */
static uint32_t s_last_explore_global_ms;       /* any explore: 2 h (gentle) */
static uint32_t s_degraded_since_ms; /* sustained degraded start, 0=ok */
static int s_dns_fail_streak;
static int s_score_smooth = -1;
static uint32_t s_same_retry_ms;     /* same-uplink reconnect attempt */
static uint32_t s_last_fail_save_ms;
static int s_explore_prev = -1;   /* return here if trial is slower */
static uint32_t s_explore_deadline_ms;
/* v1.5.4 periodic re-eval + 6 dB trial/rollback. Re-eval scan runs
   every 3-4 min while current RSSI <=-68 (even if score OK, which
   is why next_scan sat at 939 s); every re-eval logs its decision
   to the fault log (= copy log). Trial state stores the pre-trial
   live baseline for the rollback verdict 90 s after switching. */
static uint32_t s_last_reeval_scan_ms; /* 0 = boot re-eval not yet run */
static bool s_reeval_pending;          /* scan running, decision owed */
static bool s_reeval_defer_logged;     /* traffic defer logged once */
static int s_trial_idx = -1;           /* uplink being trialled */
static int s_trial_prev = -1;          /* rollback target */
static int s_trial_prev_score;
static int s_trial_prev_rssi;
static uint32_t s_trial_deadline_ms;
static uint32_t s_trial_cooldown_until[MAX_UPLINKS]; /* trial-only */
static uint32_t s_tp_prev_ms;
/* AP invariant state: AP+portal stay up even if the uplink dies.
   s_ap_started tracks WIFI_EVENT_AP_START/STOP; s_ap_cfg_* is the
   last AP config actually applied (channel excluded: in APSTA the
   driver moves the AP channel to follow the STA, and re-applying
   config for a channel change restarts the AP and drops clients). */
static volatile bool s_ap_started;
static volatile bool s_ap_stop_evt;
static volatile bool s_ap_start_evt;
static volatile int s_ap_chan_from; /* STA channel-sync AP move, for log */
static volatile int s_ap_chan_to;
static bool s_ap_cfg_valid;
static char s_ap_cfg_ssid[33];
static char s_ap_cfg_password[65];
static int s_ap_cfg_authmode;
static int s_ap_cfg_max_conn;
static int s_ap_cfg_hidden;
static int s_ap_channel_last;
static uint32_t s_ap_recoveries;
static uint32_t s_ap_last_recovery_ms;
static uint32_t s_ap_stop_ms; /* v1.5.5 AP restart grace */
static uint32_t s_client_drop_ms[8]; static int s_client_drop_head;
static int s_confirm_idx = -1, s_confirm_count;
static char s_reeval_last_log[96]; static uint32_t s_reeval_last_log_ms;
static uint32_t s_ap_health_ms;
static bool s_ap_down_logged;
static char s_country_applied[3];
static bool s_country_applied_valid;
static int s_tx_want_applied_qdbm = -1;
static uint32_t s_probe_next_ms;   /* jittered gentle probe schedule */
static uint32_t s_nat_retry_ms;
static uint32_t s_dhcp_retry_ms;
static uint32_t s_last_captive_ms;
static uint32_t s_next_idle_scan_ms;
static int s_same_retry_count;
/* v1.6.0 event-driven health state */
static uint32_t s_epoch;               /* bumped on uplink/IP/DNS/NAT/AP change */
static uint32_t s_epoch_ms;
static uint16_t s_fw_prev;
static uint32_t s_counter_prev_ms;
static uint32_t s_fw_pps;
/* Effective fw for dead declaration: current, or the latched
   streak-start rate while a streak is building. */
static int streak_fw_eff(void)
{
    int fw = (int)s_fw_pps;
    if (s_probe_fail_streak > 0 && s_streak_fw_pps > fw)
        fw = s_streak_fw_pps;
    return fw;
}
static int s_fw_peak_pps;              /* SUSTAINED flowing peak only */
static uint32_t s_fw_peak_ms;
static uint32_t s_fw_sustain_start_ms; /* fw>=20 continuously since */
static int s_fw_sustain_peak;
static uint32_t s_last_fw_ms;
static bool s_stall_latched;           /* advisory stall evidence */
static int s_stall_peak_pps;
static uint32_t s_stall_cooldown_until_ms;
static uint32_t s_stall_latched_ms;    /* v1.6.2 latch TTL 15 s */
static bool s_last_net_ok, s_last_dns_ok; /* last probe bundle legs */
static int s_gw_dns_fail_streak;       /* gw+dns both failing rounds */
static uint32_t s_sat_since_ms;        /* fw>=120 sustained start */
static bool s_dead_episode_counted;    /* EWMA: dead episode once */
static uint32_t s_last_client_seen_ms; /* auto-scan 5 min gate */
static int s_ok_pass_streak;           /* confirm-clear needs 2 */
static bool s_ip_change_refresh;
static uint32_t s_no_client_since_ms;
static uint32_t s_last_auto_scan_ms;
static uint32_t s_probe_defer_since_ms;
static uint32_t s_confirm_at_ms;
static uint32_t s_captive_since_ms;
static uint32_t s_icmp_blocked_until_ms;
static logic_fault_t s_fault = LOGIC_FAULT_HEALTHY;
static uint32_t s_fault_since_ms;
static int s_ladder_stage;
static uint32_t s_ladder_done_mask;
static uint32_t s_ladder_next_ms;
static uint32_t s_ladder_episode_start_ms;
static int s_ladder_signature = -1;
static uint32_t s_last_repair_ms[8];
static uint32_t s_fw_deauth_ms;        /* firmware-initiated deauth tag */
static volatile bool s_ap_client_join_evt;
static char s_dns_working[16];         /* resolver that just answered */
static volatile uint32_t s_assoc_ms;
static uint32_t s_got_ip_ms, s_switch_start_ms;
static int s_switch_from_channel;
static uint32_t s_connect_deadline_ms;
/* Brownout state owned by main.c: never raise TX above its cap. */
extern volatile bool g_brownout_this_boot;
extern volatile int g_brownout_count;

/* client IP/hostname cache from DHCP events */
typedef struct { uint8_t mac[6]; char ip[16]; char host[32]; uint32_t seen_ms; } client_info_t;
static client_info_t s_clients[MAX_CLIENTS_CAP * 2];

/* antenna test */
static volatile bool s_ant_running;
static char s_ant_result[512] = "{\"running\":false,\"runs\":[]}";

uint32_t wifi_mgr_uptime_s(void) { return now_ms() / 1000; }
uint32_t wifi_mgr_heartbeat(void) { return s_heartbeat; }
uint32_t wifi_mgr_scan_generation(void) { return s_scan_generation; }
static void esc(char *dst, size_t cap, const char *src);
void *wifi_mgr_ap_netif(void) { return s_ap_netif; }
void *wifi_mgr_sta_netif(void) { return s_sta_netif; }
bool wifi_mgr_ap_up(void)
{
    if (!s_wifi_started || !s_ap_netif) return false;
    wifi_mode_t mode;
    if (esp_wifi_get_mode(&mode) != ESP_OK || mode != WIFI_MODE_APSTA)
        return false;
    if (!esp_netif_is_netif_up(s_ap_netif)) return false;
    wifi_sta_list_t list = {0};
    return esp_wifi_ap_get_sta_list(&list) == ESP_OK;
}

/* Gentle-on-router jitter: base + 0..25% random, so probes/scans/
   retries never sync into a periodic burst against the main router. */
static uint32_t jitter_ms(uint32_t base)
{
    return base + (base / 4 ? esp_random() % (base / 4 + 1) : 0);
}
static void deauth_all_clients(void);
static void epoch_bump(const char *why)
{
    s_epoch++; s_epoch_ms = now_ms();
    ESP_LOGI(TAG, "epoch %u (%s): lease proof must re-earn",
             (unsigned)s_epoch, why);
}
static void nat_reset(const char *why)
{
    if (!s_ap_netif || !s_wifi_started) return;
    uint32_t heap_before = esp_get_free_heap_size();
    esp_netif_napt_disable(s_ap_netif);
    esp_err_t e = esp_netif_napt_enable(s_ap_netif);
    s_nat_ok = e == ESP_OK;
    s_st.nat_ok = s_nat_ok;
    epoch_bump("nat_reset");
    ESP_LOGI(TAG, "NAT reset (%s): %s heap %u->%u", why,
             esp_err_to_name(e), (unsigned)heap_before,
             (unsigned)esp_get_free_heap_size());
    if (!s_nat_ok) faultlog_add("nat", "NAT re-enable FAILED");
}

static void ap_ip_str(char *out, size_t cap)
{
    uint32_t ap = logic_ap_ip_host_order(g_cfg.ap_subnet_octet);
    snprintf(out, cap, "%u.%u.%u.%u", (unsigned)(ap >> 24),
             (unsigned)((ap >> 16) & 255), (unsigned)((ap >> 8) & 255),
             (unsigned)(ap & 255));
}

static void ip_str(uint32_t ip_nbo, char *out, size_t cap)
{
    struct in_addr a = { .s_addr = ip_nbo };
    snprintf(out, cap, "%s", inet_ntoa(a));
}

/* ---------- DHCP DNS: upstream router DNS direct, never our own ---------- */
/* MUST be called with dhcps STOPPED: esp_netif_dhcps_option(OP_SET)
   returns ESP_ERR_ESP_NETIF_DHCP_ALREADY_STARTED otherwise (v1.1.2). */
static void dhcps_options_apply_stopped(bool offer_dns)
{
    uint8_t router_offer = 0x01; /* OFFER_ROUTER: gateway = AP IP */
    /* v1.6.1: OFFER_DNS only when a real resolver is known. With
       the flag on and no DNS address, lwIP offers the AP IP itself
       as DNS (poison: no server there). Flag off = no DNS option,
       never AP-IP poison. */
    uint8_t dns_offer = offer_dns ? 0x01 : 0x00;
    uint32_t lease_min = 120;    /* MINUTES: gentle renewals (half-life 60m) */
    esp_err_t e1 = esp_netif_dhcps_option(s_ap_netif, ESP_NETIF_OP_SET,
        ESP_NETIF_ROUTER_SOLICITATION_ADDRESS, &router_offer, sizeof(router_offer));
    esp_err_t e2 = esp_netif_dhcps_option(s_ap_netif, ESP_NETIF_OP_SET,
        ESP_NETIF_DOMAIN_NAME_SERVER, &dns_offer, sizeof(dns_offer));
    esp_err_t e3 = esp_netif_dhcps_option(s_ap_netif, ESP_NETIF_OP_SET,
        ESP_NETIF_IP_ADDRESS_LEASE_TIME, &lease_min, sizeof(lease_min));
    s_dhcp_offer_applied = (e1 == ESP_OK && e2 == ESP_OK && e3 == ESP_OK);
    s_dhcp_dns_offer_enabled = offer_dns && e2 == ESP_OK;
    ESP_LOGI(TAG, "DHCP options (stopped window): router=%s dns=%s offer_dns=%d lease=%s",
             esp_err_to_name(e1), esp_err_to_name(e2), offer_dns,
             esp_err_to_name(e3));
    if (!s_dhcp_offer_applied)
        faultlog_add("dhcp", "DHCP offer options FAILED to apply");
}
static bool dns_is_ap_ip(const char *dns)
{
    char ap[16]; ap_ip_str(ap, sizeof(ap));
    return dns && dns[0] && strcmp(dns, ap) == 0;
}
/* Adopt a proven resolver as the DHCP offer + refresh clients.
   v1.6.1: an alt-DNS pass must change what phones are offered,
   never just mask a dead offered resolver in board health. */
static void adopt_dns_offer(const char *dns, const char *why)
{
    if (!dns || !dns[0] || dns_is_ap_ip(dns)) return;
    if (strcmp(s_dns_offered, dns) == 0 && s_dhcp_dns_offer_enabled)
        return; /* already offered: nothing to change */
    char prev[16];
    strlcpy(prev, s_dns_offered, sizeof(prev));
    esp_netif_dns_info_t d = {0}, d2 = {0};
    d.ip.u_addr.ip4.addr = inet_addr(dns);
    d2.ip.u_addr.ip4.addr = inet_addr(prev[0] && strcmp(prev, dns) != 0
                                      ? prev : dns);
    if (!s_dhcp_dns_offer_enabled && s_wifi_started) {
        esp_netif_dhcps_stop(s_ap_netif);
        dhcps_options_apply_stopped(true);
        esp_netif_dhcps_start(s_ap_netif);
    }
    esp_netif_set_dns_info(s_ap_netif, ESP_NETIF_DNS_MAIN, &d);
    esp_netif_set_dns_info(s_ap_netif, ESP_NETIF_DNS_BACKUP, &d2);
    strlcpy(s_dns_offered, dns, sizeof(s_dns_offered));
    ip_str(d2.ip.u_addr.ip4.addr, s_dns2_offered, sizeof(s_dns2_offered));
    strlcpy(s_st.dns, dns, sizeof(s_st.dns));
    strlcpy(s_st.dns2, s_dns2_offered, sizeof(s_st.dns2));
    strlcpy(s_dns_working, dns, sizeof(s_dns_working));
    strlcpy(s_dns_override, dns, sizeof(s_dns_override));
    /* Remember upstream main at adoption: dhcp_dns_update keeps the
       override until the upstream DNS source itself changes. */
    esp_netif_dns_info_t up = {0};
    if (esp_netif_get_dns_info(s_sta_netif, ESP_NETIF_DNS_MAIN, &up) == ESP_OK)
        ip_str(up.ip.u_addr.ip4.addr, s_dns_override_src,
               sizeof(s_dns_override_src));
    else
        strlcpy(s_dns_override_src, prev, sizeof(s_dns_override_src));
    s_dhcp_dns_valid = true;
    s_st.dhcp_offer_ok = s_dhcp_offer_applied;
    epoch_bump("dns_adopt");
    s_stall_latched = false; s_fw_peak_pps = 0;
    char msg[96];
    snprintf(msg, sizeof(msg), "DNS offer %s -> %s (%s), clients refreshed",
             prev[0] ? prev : "(none)", dns, why);
    faultlog_add("dns", msg);
    ESP_LOGW(TAG, "%s", msg);
    if (s_st.ap_clients > 0) {
        s_st.deauth_done = true;
        deauth_all_clients(); /* leases held the dead resolver */
    }
}

static bool dns_probe_once(const char *dns_ip);
static void dhcp_dns_update(bool force)
{
    esp_netif_dns_info_t dns = {0}, dns2 = {0};
    bool have = false, have2 = false;
    if (s_st.sta_has_ip &&
        esp_netif_get_dns_info(s_sta_netif, ESP_NETIF_DNS_MAIN, &dns) == ESP_OK &&
        dns.ip.u_addr.ip4.addr != 0)
        have = true;
    if (have &&
        esp_netif_get_dns_info(s_sta_netif, ESP_NETIF_DNS_BACKUP, &dns2) == ESP_OK &&
        dns2.ip.u_addr.ip4.addr != 0 &&
        dns2.ip.u_addr.ip4.addr != dns.ip.u_addr.ip4.addr)
        have2 = true;
    /* Gateway fallback (router resolver) + AP-IP poison filter. */
    {
        esp_netif_ip_info_t ip = {0};
        uint32_t gw = 0;
        if (s_st.sta_has_ip &&
            esp_netif_get_ip_info(s_sta_netif, &ip) == ESP_OK)
            gw = ntohl(ip.gw.addr);
        uint32_t em = 0, eb = 0;
        logic_dns_effective(have ? ntohl(dns.ip.u_addr.ip4.addr) : 0,
                            have2 ? ntohl(dns2.ip.u_addr.ip4.addr) : 0,
                            gw, logic_ap_ip_host_order(g_cfg.ap_subnet_octet),
                            &em, &eb);
        if (em) {
            dns.ip.u_addr.ip4.addr = htonl(em); have = true;
            dns2.ip.u_addr.ip4.addr = htonl(eb); have2 = eb != 0;
        } else {
            have = false; have2 = false;
        }
    }
    char dns_s[16] = "", dns2_s[16] = "";
    if (have) ip_str(dns.ip.u_addr.ip4.addr, dns_s, sizeof(dns_s));
    if (have2) ip_str(dns2.ip.u_addr.ip4.addr, dns2_s, sizeof(dns2_s));
    ap_ip_str(s_st.ap_ip, sizeof(s_st.ap_ip));
    /* v1.6.1 alt-DNS latch: keep the adopted working resolver
       while the upstream main is unchanged (re-offering the dead
       main 30 s later was the masking loop). Upstream source
       change (new uplink/DNS) clears the latch. */
    if (s_dns_override[0] && have) {
        if (strcmp(dns_s, s_dns_override) == 0) {
            s_dns_override[0] = 0; s_dns_override_src[0] = 0;
        } else if (s_dns_override_src[0] &&
                   strcmp(dns_s, s_dns_override_src) != 0) {
            s_dns_override[0] = 0; s_dns_override_src[0] = 0;
        } else {
            strlcpy(dns_s, s_dns_override, sizeof(dns_s));
            dns.ip.u_addr.ip4.addr = inet_addr(dns_s);
            have = true;
        }
    }
    if (!have) {
        /* v1.6.1: uplink DNS gone: KEEP last known resolver offer.
           Clearing it made dhcps offer the AP IP as DNS (poison)
           and broke phones that could still resolve via the last
           resolver once any path returned. */
        if (s_dns_offered[0] && !dns_is_ap_ip(s_dns_offered)) {
            strlcpy(s_st.dns, s_dns_offered, sizeof(s_st.dns));
            strlcpy(s_st.dns2, s_dns2_offered, sizeof(s_st.dns2));
            s_st.dns_ok = false;
            s_st.dhcp_offer_ok = s_dhcp_offer_applied;
            return;
        }
        /* No resolver ever known: OFFER_DNS off, never AP-IP. */
        if (s_dhcp_dns_offer_enabled && s_wifi_started) {
            esp_netif_dhcps_stop(s_ap_netif);
            dhcps_options_apply_stopped(false);
            esp_netif_dhcps_start(s_ap_netif);
            faultlog_add("dns", "no resolver known: DNS offer off (no AP-IP poison)");
        }
        s_st.dns[0] = 0; s_st.dns2[0] = 0; s_st.dns_ok = false;
        s_st.dhcp_offer_ok = s_dhcp_offer_applied;
        return;
    }
    if (!force && s_dhcp_dns_valid && s_dhcp_dns_offer_enabled &&
        strcmp(s_dns_offered, dns_s) == 0 &&
        strcmp(s_dns2_offered, dns2_s) == 0) {
        strlcpy(s_st.dns, dns_s, sizeof(s_st.dns));
        strlcpy(s_st.dns2, dns2_s, sizeof(s_st.dns2));
        return; /* leases/DHCP untouched when DNS did not change */
    }
    bool dns_changed = s_dhcp_dns_valid &&
        (strcmp(s_dns_offered, dns_s) != 0 ||
         strcmp(s_dns2_offered, dns2_s) != 0);
    if ((!s_dhcp_offer_applied || !s_dhcp_dns_offer_enabled) &&
        s_wifi_started) {
        esp_netif_dhcps_stop(s_ap_netif);
        dhcps_options_apply_stopped(true);
        esp_netif_dhcps_start(s_ap_netif);
        ESP_LOGI(TAG, "DHCP offer flags applied via dhcps restart");
    }
    {
        esp_err_t de1 = esp_netif_set_dns_info(s_ap_netif,
                                               ESP_NETIF_DNS_MAIN, &dns);
        esp_err_t de2 = esp_netif_set_dns_info(s_ap_netif,
                                               ESP_NETIF_DNS_BACKUP, &dns2);
        if (de1 != ESP_OK || de2 != ESP_OK)
            faultlog_add("dns", "offering upstream DNS to clients FAILED");
    }
    if (dns_changed) epoch_bump("dns_change");
    if (dns_changed && s_st.ap_clients > 0) {
        /* DNS test before deauth: if the DNS already in phone
           leases still answers via the new uplink, keep leases;
           new leases get the new DNS. Deauth only if old dead. */
        if (s_dns_offered[0] && dns_probe_once(s_dns_offered)) {
            faultlog_add("dns", "DNS changed but old resolver answers, leases kept");
            ESP_LOGI(TAG, "old DNS %s answers via new uplink, no deauth",
                     s_dns_offered);
        } else {
            ESP_LOGI(TAG, "DNS changed + old dead: deauth for fresh DHCP");
            faultlog_add("dns", "DNS changed, old dead, clients refreshed");
            s_st.deauth_done = true;
            deauth_all_clients();
        }
    }
    strlcpy(s_dns_offered, dns_s, sizeof(s_dns_offered));
    strlcpy(s_dns2_offered, dns2_s, sizeof(s_dns2_offered));
    strlcpy(s_st.dns, dns_s, sizeof(s_st.dns));
    strlcpy(s_st.dns2, dns2_s, sizeof(s_st.dns2));
    s_dhcp_dns_valid = true;
    s_st.dhcp_offer_ok = s_dhcp_offer_applied;
    ESP_LOGI(TAG, "DHCP offered to clients: gateway=%s dns=%s%s%s offer_applied=%d",
             s_st.ap_ip, s_st.dns,
             have2 ? ", " : "", have2 ? s_st.dns2 : "", s_dhcp_offer_applied);
}

static void ap_ip_apply(void)
{
    uint32_t ap = logic_ap_ip_host_order(g_cfg.ap_subnet_octet);
    esp_netif_ip_info_t ip = {0};
    IP4_ADDR(&ip.ip, (ap >> 24) & 255, (ap >> 16) & 255, (ap >> 8) & 255, ap & 255);
    ip.gw = ip.ip;
    IP4_ADDR(&ip.netmask, 255, 255, 255, 0);
    esp_netif_dhcps_stop(s_ap_netif);
    esp_err_t e1 = esp_netif_set_ip_info(s_ap_netif, &ip);
    dhcps_options_apply_stopped(s_dns_offered[0] && !dns_is_ap_ip(s_dns_offered)); /* only valid while stopped */
    esp_err_t e2 = esp_netif_dhcps_start(s_ap_netif);
    ap_ip_str(s_st.ap_ip, sizeof(s_st.ap_ip));
    esp_netif_ip_info_t now_ip = {0};
    esp_netif_get_ip_info(s_ap_netif, &now_ip);
    char actual[16];
    ip_str(now_ip.ip.addr, actual, sizeof(actual));
    ESP_LOGI(TAG, "AP IP apply config=%s actual=%s set=%s dhcps=%s",
             s_st.ap_ip, actual, esp_err_to_name(e1), esp_err_to_name(e2));
    if (e1 != ESP_OK || e2 != ESP_OK) {
        char d[56];
        snprintf(d, sizeof(d), "AP IP/DHCP apply FAILED set=%s dhcps=%s",
                 esp_err_to_name(e1), esp_err_to_name(e2));
        faultlog_add("dhcp", d); /* AP health check retries in place */
    }
    uint32_t ap_host = ap;
    if (s_last_ap_host && s_last_ap_host != ap_host)
        nat_reset("AP IP changed");
    s_last_ap_host = ap_host;
    dhcp_dns_update(true);
}

static void deauth_all_clients(void)
{
    s_fw_deauth_ms = now_ms(); /* churn must not count our own deauth */
    wifi_sta_list_t list = {0};
    if (esp_wifi_ap_get_sta_list(&list) != ESP_OK) return;
    for (int i = 0; i < list.num; i++) {
        uint16_t aid = 0;
        if (esp_wifi_ap_get_sta_aid(list.sta[i].mac, &aid) == ESP_OK && aid > 0)
            esp_wifi_deauth_sta(aid);
    }
}


/* ---------- v1.2.0: congestion, country/TX, auto-HT40 ---------- */
/* Low-latency mode (g_cfg.mode==1) honest effect, no QoS placebo:
   probe interval 10s->5s, disconnect grace 3s->2s, internet-dead
   confirms at +1s/+3s instead of +2s/+4s, degraded scan 5min->2min,
   eval 30s->15s. It does NOT remark traffic or change WMM queues. */
static bool low_latency(void) { return g_cfg.mode == 1; }

static bool is_own_ap_bssid(const uint8_t bssid[6])
{
    static uint8_t own[6];
    static bool own_valid;
    if (!own_valid) {
        esp_read_mac(own, ESP_MAC_WIFI_SOFTAP);
        own_valid = true;
    }
    return memcmp(own, bssid, 6) == 0;
}

/* Weighted congestion on a channel from last scan: sum of
   RSSI-strength x overlap, excluding our own AP (always on the STA
   channel, would self-report as crowding) and optionally one SSID
   (the candidate/router itself). Stale scan (>10 min) = unknown = 0. */
static int congestion_on_channel(int channel, const char *exclude_ssid)
{
    if (channel < 1 || channel > 14) return 0;
    if (!s_scan_done_ms || now_ms() - s_scan_done_ms > 600000) return 0;
    int sum = 0;
    for (int i = 0; i < s_scan_count; i++) {
        if (is_own_ap_bssid(s_scan[i].bssid)) continue;
        if (exclude_ssid && exclude_ssid[0] &&
            strcmp((char *)s_scan[i].ssid, exclude_ssid) == 0) continue;
        int d = (int)s_scan[i].primary - channel;
        sum += logic_congestion_weight(s_scan[i].rssi, d);
    }
    return sum;
}

/* Map weighted congestion to logic_score's 0..10 neighbour scale:
   one strong (-50) co-channel neighbour ~= 3, weak (-75) ~= 1. */
static int neighbours_equiv(int channel, const char *exclude_ssid)
{
    return logic_clamp_int(congestion_on_channel(channel, exclude_ssid) / 12,
                           0, 10);
}

static void update_channel_advice(void)
{
    if (!s_st.sta_connected || s_st.channel < 1) {
        strlcpy(s_channel_advice, "no uplink yet: channel follows router",
                sizeof(s_channel_advice));
        return;
    }
    if (!s_scan_done_ms || now_ms() - s_scan_done_ms > 600000) {
        strlcpy(s_channel_advice, "scan to check channel crowding",
                sizeof(s_channel_advice));
        return;
    }
    int cong[15] = {0};
    for (int ch = 1; ch <= 14; ch++) {
        cong[ch] = congestion_on_channel(ch, s_st.current_ssid);
        /* v1.5.5: other saved uplinks are the user's own alternate
           routers, not neighbours to blame. */
        for (int i = 0; i < MAX_UPLINKS; i++) {
            if (!g_cfg.uplinks[i].ssid[0]) continue;
            int with = congestion_on_channel(ch, NULL);
            int without = congestion_on_channel(ch, g_cfg.uplinks[i].ssid);
            if (with > without) cong[ch] -= (with - without);
            if (cong[ch] < 0) cong[ch] = 0;
        }
    }
    int best = logic_best_channel_1611(cong);
    int cur = s_st.channel;
    bool cur_std = (cur == 1 || cur == 6 || cur == 11);
    if (logic_channel_advice_needed(cong[cur], cong[best]))
        snprintf(s_channel_advice, sizeof(s_channel_advice),
                 "ch%d crowded (load %d vs ch%d %d): set router to ch%d",
                 cur, cong[cur], best, cong[best], best);
    else if (!cur_std)
        snprintf(s_channel_advice, sizeof(s_channel_advice),
                 "ch%d non-standard, crowding low (load %d): no change needed",
                 cur, cong[cur]);
    else
        snprintf(s_channel_advice, sizeof(s_channel_advice),
                 "ch%d OK: crowding low, no router change needed", cur);
}

/* Apply max TX power. tx_power_dbm=0 means MAX legal: request 80 qdBm
   (20 dBm, driver max); the country domain caps it to the legal value.
   Must run after WiFi start AND after country set (and again after
   connect, when AUTO country may change) — earlier code capped auto
   at 17 dBm and set it even before start, where it silently failed. */
static void apply_tx_power(void)
{
    if (!s_wifi_started) return;
    int want_qdbm = g_cfg.tx_power_dbm > 0
        ? logic_clamp_int(g_cfg.tx_power_dbm, 2, 20) * 4 : 80;
    /* Brownout boot: cap here too. Previously got-IP/settings raised
       TX back to max and the supervisor only re-capped up to 5 s
       later, so every switch on a weak PSU re-armed the brownout. */
    int bo_cap = logic_brownout_cap_qdbm(g_brownout_this_boot,
                                         g_brownout_count, now_ms() / 1000);
    if (bo_cap && want_qdbm > bo_cap) want_qdbm = bo_cap;
    if (want_qdbm == s_tx_want_applied_qdbm) return; /* no radio churn */
    esp_err_t e = esp_wifi_set_max_tx_power((int8_t)want_qdbm);
    if (e == ESP_OK) s_tx_want_applied_qdbm = want_qdbm;
    int8_t actual = 0;
    if (esp_wifi_get_max_tx_power(&actual) == ESP_OK)
        s_st.tx_power_qdbm = actual;
    ESP_LOGI(TAG, "TX power want=%d qdBm actual=%d qdBm (%.1f dBm) err=%s cc=%s",
             want_qdbm, s_st.tx_power_qdbm, s_st.tx_power_qdbm / 4.0,
             esp_err_to_name(e), g_cfg.country);
    if (e != ESP_OK) {
        faultlog_add("tx_power", "set_max_tx_power FAILED");
    } else if (s_st.tx_power_qdbm + 4 < want_qdbm &&
               s_tx_reported_qdbm < 0) { /* once per boot, no spam */
        s_tx_reported_qdbm = s_st.tx_power_qdbm;
        char d[96];
        snprintf(d, sizeof(d),
                 "TX %.1f dBm is the legal max for %s (asked %.1f, "
                 "country limit applies - not a fault)",
                 s_st.tx_power_qdbm / 4.0, g_cfg.country,
                 want_qdbm / 4.0);
        faultlog_add("tx_power", d);
    }
}

static void apply_country(void)
{
    if (!s_wifi_started) return;
    const char *cc = logic_country_supported(g_cfg.country)
                         ? g_cfg.country : "PK";
    /* Apply ONLY on change: set_country switches PHY init data and
       can restart the SoftAP. It was re-applied on every settings
       save and (via set_country_code) before every scan. */
    if (s_country_applied_valid &&
        strcmp(s_country_applied, cc) == 0) return;
    esp_err_t e;
    if (strcmp(cc, "PK") == 0) {
        /* "PK" is NOT in IDF's esp_wifi_set_country_code supported list,
           so it was silently rejected and the radio stayed in "01"
           world-safe (ch1-11). Manual country struct for Pakistan:
           ch1-13, 20 dBm max, policy MANUAL (never overridden). */
        wifi_country_t pk = { .cc = {'P', 'K', 0}, .schan = 1, .nchan = 13,
                              .max_tx_power = 20,
                              .policy = WIFI_COUNTRY_POLICY_MANUAL };
        e = esp_wifi_set_country(&pk);
    } else {
        /* ieee80211d OFF (manual policy): the uplink router's country
           IE must never flip our regulatory domain/PHY on a switch,
           which can move/stop the SoftAP. Configured country only. */
        e = esp_wifi_set_country_code(cc, false);
        if (e != ESP_OK) {
            /* Several codes logic_country_supported accepts are also
               absent from the driver list; fall back loudly, not silently. */
            char d[96];
            snprintf(d, sizeof(d),
                     "country %s rejected by driver (%s), using 01 world-safe",
                     cc, esp_err_to_name(e));
            faultlog_add("country", d);
            e = esp_wifi_set_country_code("01", false);
        }
    }
    if (e != ESP_OK) {
        char d[96];
        snprintf(d, sizeof(d), "country %s apply FAILED: %s",
                 cc, esp_err_to_name(e));
        faultlog_add("country", d);
        ESP_LOGW(TAG, "%s", d);
    } else {
        strlcpy(s_country_applied, cc, sizeof(s_country_applied));
        s_country_applied_valid = true;
        s_tx_want_applied_qdbm = -1; /* country caps TX: re-apply next */
    }
}

/* AP config re-apply ONLY when the beacon config actually changed
   (or force=true from AP health recovery). esp_wifi_set_config(AP)
   on a running SoftAP restarts it and deauths every client, so the
   old unconditional call (boot x2, every settings save, reapply)
   made the AP vanish/reappear for no reason. Channel is NOT part
   of the signature: APSTA channel follows the STA automatically. */
static void apply_ap_settings_ex(bool force)
{
    wifi_config_t ap = {0};
    if (!g_cfg.configured) {
        uint8_t mac[6];
        esp_read_mac(mac, ESP_MAC_WIFI_SOFTAP);
        snprintf((char *)ap.ap.ssid, sizeof(ap.ap.ssid),
                 "Repeater-Setup-%02X%02X", mac[4], mac[5]);
        ap.ap.ssid_len = strlen((char *)ap.ap.ssid);
        ap.ap.authmode = WIFI_AUTH_OPEN;
        ap.ap.max_connection = 4;
    } else {
        strlcpy((char *)ap.ap.ssid, g_cfg.ap_ssid, sizeof(ap.ap.ssid));
        ap.ap.ssid_len = strlen(g_cfg.ap_ssid);
        if (g_cfg.ap_password[0]) {
            strlcpy((char *)ap.ap.password, g_cfg.ap_password, sizeof(ap.ap.password));
            ap.ap.authmode = WIFI_AUTH_WPA2_WPA3_PSK;
            ap.ap.pmf_cfg.capable = true;
            ap.ap.pmf_cfg.required = false;
        } else {
            ap.ap.authmode = WIFI_AUTH_OPEN;
        }
        ap.ap.max_connection = (uint8_t)logic_clamp_int(g_cfg.max_clients, 1, MAX_CLIENTS_CAP);
        ap.ap.ssid_hidden = g_cfg.hide_ssid ? 1 : 0;
    }
    /* Keep the AP on its current channel (STA-synced); never request
       ch6/a stale channel, which would bounce the AP off the STA
       channel and drop clients until the driver re-syncs. */
    wifi_config_t cur_ap = {0};
    int cur_ch = 0;
    if (esp_wifi_get_config(WIFI_IF_AP, &cur_ap) == ESP_OK)
        cur_ch = cur_ap.ap.channel;
    /* v1.5.5: STA channel first. Preserving stored config ch1
       while STA was on ch11 restarted AP on ch1, driver re-synced,
       clients dropped twice (recovery #24 loop). */
    ap.ap.channel = (uint8_t)(s_st.channel >= 1 && s_st.channel <= 14
                              ? s_st.channel
                              : cur_ch >= 1 && cur_ch <= 14 ? cur_ch : 6);
    ap.ap.beacon_interval = 100;
    ap.ap.dtim_period = 1;
    /* v1.6.4 CSA: 5 announcement beacons (~0.5 s) so clients
       follow the AP channel move without disconnecting, half the
       v1.6.3 traffic pause. Driver does CSA in APSTA; we never
       call esp_wifi_set_channel ourselves with clients. */
    ap.ap.csa_count = 5;
    bool same = s_ap_cfg_valid &&
        strcmp(s_ap_cfg_ssid, (char *)ap.ap.ssid) == 0 &&
        strcmp(s_ap_cfg_password, (char *)ap.ap.password) == 0 &&
        s_ap_cfg_authmode == (int)ap.ap.authmode &&
        s_ap_cfg_max_conn == (int)ap.ap.max_connection &&
        s_ap_cfg_hidden == (int)ap.ap.ssid_hidden &&
        cur_ap.ap.csa_count == 5;
    if (!force && same && (!s_wifi_started || s_ap_started)) {
        /* Beacon config unchanged and AP up: do not restart the AP. */
    } else {
        esp_err_t err = esp_wifi_set_config(WIFI_IF_AP, &ap);
        if (err != ESP_OK) {
            ESP_LOGE(TAG, "AP config failed: %s", esp_err_to_name(err));
            char d[56];
            snprintf(d, sizeof(d), "AP set_config FAILED %s ch=%d",
                     esp_err_to_name(err), ap.ap.channel);
            faultlog_add("ap_down", d);
            s_ap_cfg_valid = false;
        } else {
            strlcpy(s_ap_cfg_ssid, (char *)ap.ap.ssid,
                    sizeof(s_ap_cfg_ssid));
            strlcpy(s_ap_cfg_password, (char *)ap.ap.password,
                    sizeof(s_ap_cfg_password));
            s_ap_cfg_authmode = (int)ap.ap.authmode;
            s_ap_cfg_max_conn = (int)ap.ap.max_connection;
            s_ap_cfg_hidden = (int)ap.ap.ssid_hidden;
            s_ap_cfg_valid = true;
            ESP_LOGI(TAG, "AP config applied ssid=%s ch=%d hidden=%d "
                          "max=%d force=%d",
                     ap.ap.ssid, ap.ap.channel, ap.ap.ssid_hidden,
                     ap.ap.max_connection, force);
        }
    }
    /* Protocol once, before start: 11b/g/n on BOTH interfaces so a far
       router can fall back to robust low rates (no fixed rate anywhere).
       LR deliberately NOT enabled: Espressif LR rates only work between
       Espressif devices, a normal router cannot use them, and the LR
       bitmap risks scan/rate quirks for zero gain here. WMM/QoS is
       driver-on for 802.11n (no switch exists); no TOS remarking. */
    if (!s_protocol_applied) {
        uint8_t proto = WIFI_PROTOCOL_11B | WIFI_PROTOCOL_11G |
                        WIFI_PROTOCOL_11N;
        esp_err_t p1 = esp_wifi_set_protocol(WIFI_IF_STA, proto);
        /* v1.5.1: AP 11g/n only (no 11b protection overhead on phone leg) */
        esp_err_t p2 = esp_wifi_set_protocol(WIFI_IF_AP,
            WIFI_PROTOCOL_11G | WIFI_PROTOCOL_11N);
        if (p1 == ESP_OK && p2 == ESP_OK) s_protocol_applied = true;
        else ESP_LOGW(TAG, "set_protocol 11bgn sta=%s ap=%s",
                      esp_err_to_name(p1), esp_err_to_name(p2));
    }
    if (s_wifi_started) {
        apply_country();       /* country first: it caps TX + channels */
        apply_tx_power();      /* then max TX within that country */
        /* Power save OFF (24/7 repeater): PS_NONE is the STA setting;
           SoftAP has no PS mode. Re-assert on every settings apply. */
        esp_err_t pse = esp_wifi_set_ps(WIFI_PS_NONE);
        if (pse != ESP_OK) faultlog_add("power_save", "PS_NONE FAILED");
    }
}

void wifi_mgr_apply_ap_settings(void) { apply_ap_settings_ex(false); }

/* v1.1.1: after setup/AP rename, set_config alone left DHCP/NAT stale
   (clients joined renamed AP, got no usable lease/gateway, no internet).
   Re-apply AP config, AP IP + DHCP server, NAT and DNS together. */
void wifi_mgr_reapply_ap_network(void)
{
    wifi_mgr_apply_ap_settings();
    /* ap_ip_apply stops/starts dhcps: only when the AP IP is actually
       wrong or DHCP offer flags are missing, not on every save. */
    esp_netif_ip_info_t ip = {0};
    uint32_t want = logic_ap_ip_host_order(g_cfg.ap_subnet_octet);
    bool ip_ok = esp_netif_get_ip_info(s_ap_netif, &ip) == ESP_OK &&
                 ntohl(ip.ip.addr) == want;
    if (!ip_ok || !s_dhcp_offer_applied)
        ap_ip_apply(); /* dhcps stop, set IP/gw, dhcps start, options */
    if (s_wifi_started) {
        esp_err_t e = esp_netif_napt_enable(s_ap_netif);
        s_nat_ok = e == ESP_OK;
        s_st.nat_ok = s_nat_ok;
        ESP_LOGI(TAG, "AP network reapplied: ap=%s NAT=%s clients=%d",
                 s_st.ap_ip, esp_err_to_name(e), s_st.ap_clients);
        if (!s_nat_ok) faultlog_add("nat", "NAT enable FAILED on AP reapply");
    }
    dhcp_dns_update(true);
}

/* AP health check + recovery, manager task only, every 2 s.
   Invariant: AP+portal stay up even if the uplink dies. If the AP
   beacon config/netif/mode is lost, re-apply AP config in place:
   never esp_wifi_stop/start, never reboot for uplink/AP loss.
   Recovery is deferred only while STA is connecting/scanning
   (bounded by connect/scan timeouts) so set_config cannot race a
   channel sync; rate-limited to one attempt per 10 s. */
static void ap_health_check(void)
{
    uint32_t now = now_ms();
    if (s_ap_chan_to) {
        char d[56];
        snprintf(d, sizeof(d), "AP ch%d->ch%d uplink sync, clients rejoin",
                 s_ap_chan_from, s_ap_chan_to);
        faultlog_add("ap_channel", d);
        s_ap_chan_from = 0;
        s_ap_chan_to = 0;
    }
    if (s_ap_start_evt) {
        s_ap_start_evt = false;
        char d[56];
        snprintf(d, sizeof(d), "AP up ch=%d clients=%d sta_ch=%d",
                 s_ap_channel_last, s_st.ap_clients, s_st.channel);
        faultlog_add("ap_up", d);
        s_ap_down_logged = false;
    }
    if (s_ap_stop_evt) {
        s_ap_stop_evt = false;
        s_ap_stop_ms = now;
        /* v1.5.5: do NOT invalidate beacon config on AP_STOP. Driver
           channel-sync/bandwidth restarts stop+start the AP with the
           same config; clearing the flag manufactured a
           beacon_config_lost recovery that restarted it again. */
        char d[56];
        snprintf(d, sizeof(d),
                 "AP STOP evt connecting=%d scanning=%d sta_ch=%d",
                 s_connecting, s_scan_running ? 1 : 0, s_st.channel);
        faultlog_add("ap_down", d);
        s_ap_down_logged = true;
    }
    if (!s_wifi_started) return;
    if (s_ap_health_ms && now - s_ap_health_ms < 2000) return;
    s_ap_health_ms = now;
    wifi_mode_t mode = WIFI_MODE_NULL;
    bool mode_ok = esp_wifi_get_mode(&mode) == ESP_OK &&
                   mode == WIFI_MODE_APSTA;
    wifi_config_t cur = {0};
    bool cfg_ok = esp_wifi_get_config(WIFI_IF_AP, &cur) == ESP_OK;
    int cur_ch = cfg_ok ? cur.ap.channel : 0;
    /* v1.5.5 truthful channel: actual radio channel, not stored
       AP config (stale ch1 while beaconing on STA ch9/11). */
    {
        uint8_t prim = 0; wifi_second_chan_t sec = WIFI_SECOND_CHAN_NONE;
        if (esp_wifi_get_channel(&prim, &sec) == ESP_OK &&
            prim >= 1 && prim <= 14)
            s_ap_channel_last = prim;
        else if (s_st.channel >= 1 && s_st.channel <= 14)
            s_ap_channel_last = s_st.channel;
    }
    bool beacon_ok = cfg_ok && s_ap_cfg_ssid[0] &&
        strcmp((char *)cur.ap.ssid, s_ap_cfg_ssid) == 0 &&
        (int)cur.ap.ssid_hidden == s_ap_cfg_hidden &&
        (int)cur.ap.max_connection == s_ap_cfg_max_conn &&
        (int)cur.ap.authmode == s_ap_cfg_authmode;
    esp_netif_ip_info_t ip = {0};
    uint32_t want_ip = logic_ap_ip_host_order(g_cfg.ap_subnet_octet);
    bool ip_ok = esp_netif_get_ip_info(s_ap_netif, &ip) == ESP_OK &&
                 ntohl(ip.ip.addr) == want_ip;
    bool netif_ok = esp_netif_is_netif_up(s_ap_netif);
    wifi_sta_list_t list = {0};
    bool list_ok = esp_wifi_ap_get_sta_list(&list) == ESP_OK;
    if (!s_ap_started && mode_ok && beacon_ok && netif_ok && list_ok) {
        s_ap_started = true; /* AP_START missed: infer from driver */
        faultlog_add("ap_up", "AP up (inferred, no AP_START evt)");
    }
    bool up = mode_ok && s_ap_started && beacon_ok && ip_ok &&
              netif_ok && list_ok && s_dhcp_offer_applied;
    s_st.ap_up = up;
    s_st.ap_channel = s_ap_channel_last;
    s_st.ap_recoveries = s_ap_recoveries;
    if (up) { s_ap_down_logged = false; return; }
    const char *why = !mode_ok ? "mode_not_apsta" :
                      !s_ap_started ? "ap_not_started" :
                      !beacon_ok ? "beacon_config_lost" :
                      !ip_ok ? "ap_ip_wrong" :
                      !netif_ok ? "ap_netif_down" :
                      !s_dhcp_offer_applied ? "dhcp_offer_missing" :
                      "sta_list_failed";
    if (!s_ap_down_logged) {
        char d[56];
        snprintf(d, sizeof(d), "AP down: %s mode=%d ch=%d clients=%d",
                 why, (int)mode, cur_ch, s_st.ap_clients);
        faultlog_add("ap_down", d);
        s_ap_down_logged = true;
    }
    if (s_connecting >= 0 || s_scan_running) return; /* defer, bounded */
    /* v1.5.5: AP restart grace — driver sync restarts AP briefly;
       give AP_START/inference 5 s before any recovery re-apply. */
    if (!s_ap_started && s_ap_stop_ms && now - s_ap_stop_ms < 5000)
        return;
    if (s_ap_last_recovery_ms &&
        now - s_ap_last_recovery_ms < 10000) return;
    s_ap_last_recovery_ms = now;
    s_ap_recoveries++;
    char d[56];
    snprintf(d, sizeof(d), "re-apply AP config #%u (%s), no reboot",
             (unsigned)s_ap_recoveries, why);
    faultlog_add("ap_recovery", d);
    if (!mode_ok) esp_wifi_set_mode(WIFI_MODE_APSTA);
    /* Force beacon re-apply only for beacon/mode/start faults; an
       IP/DHCP-only fault must not restart the AP under clients. */
    if (!mode_ok || !s_ap_started || !beacon_ok)
        apply_ap_settings_ex(true);
    if (!ip_ok || !s_dhcp_offer_applied) ap_ip_apply();
    if (!s_nat_ok)
        s_nat_ok = esp_netif_napt_enable(s_ap_netif) == ESP_OK;
    s_st.nat_ok = s_nat_ok;
    s_st.ap_recoveries = s_ap_recoveries;
}

/* ---------- events: flags only, manager task does the work ---------- */
static void on_wifi_event(void *arg, esp_event_base_t base, int32_t id, void *data)
{
    (void)arg; (void)base;
    if (id == WIFI_EVENT_AP_START) {
        s_ap_started = true;
        s_ap_start_evt = true; /* manager logs; no NVS in event task */
    } else if (id == WIFI_EVENT_AP_STOP) {
        s_ap_started = false;
        s_ap_stop_evt = true;
    } else if (id == WIFI_EVENT_STA_CONNECTED) {
        s_sta_connected_evt = true;
        s_assoc_ms = now_ms();
        wifi_event_sta_connected_t *e = data;
        /* APSTA: AP channel auto-follows STA. A channel change here
           is the unavoidable AP move that drops/rejoins clients;
           record it so the copy log explains the disconnect. */
        if (s_ap_channel_last && e->channel &&
            e->channel != s_ap_channel_last) {
            s_ap_chan_from = s_ap_channel_last;
            s_ap_chan_to = e->channel;
        }
        if (e->channel) s_ap_channel_last = e->channel;
        s_st.channel = e->channel;
    } else if (id == WIFI_EVENT_STA_DISCONNECTED) {
        wifi_event_sta_disconnected_t *e = data;
        s_last_disconnect_reason = e->reason;
        s_disconnect_evt_ms = now_ms();
        s_sta_drop_rssi = e->rssi;
        s_sta_drop_evt = true; /* manager logs forensics, no NVS here */
        s_sta_connected_evt = false;
        s_sta_got_ip_evt = false;
    } else if (id == WIFI_EVENT_AP_STADISCONNECTED) {
        wifi_event_ap_stadisconnected_t *e = data;
        s_ap_client_drop_reason = e->reason;
        s_ap_client_drop_evt = true;
    } else if (id == WIFI_EVENT_SCAN_DONE) {
        uint16_t n = SCAN_MAX;
        if (esp_wifi_scan_get_ap_records(&n, s_scan) == ESP_OK) {
            s_scan_count = n;
            s_scan_done_ms = now_ms();
            strlcpy(s_scan_state, "done", sizeof(s_scan_state));
            s_scan_error[0] = 0;
        } else {
            strlcpy(s_scan_state, "error", sizeof(s_scan_state));
            strlcpy(s_scan_error, "scan results unavailable",
                    sizeof(s_scan_error));
        }
        s_scan_running = false;
        s_st.scanning = false;
    } else if (id == WIFI_EVENT_AP_STACONNECTED) {
        s_ap_client_join_evt = true; /* event-driven probe, no polling scan */
        wifi_event_ap_staconnected_t *e = data;
        ESP_LOGI(TAG, "AP client joined mac=%02x:%02x:%02x:%02x:%02x:%02x aid=%d",
                 e->mac[0], e->mac[1], e->mac[2], e->mac[3], e->mac[4],
                 e->mac[5], e->aid);
        for (int i = 0; i < MAX_DENYLIST; i++) {
            static const uint8_t zero[6] = {0};
            if (memcmp(g_cfg.denylist[i], zero, 6) != 0 &&
                memcmp(g_cfg.denylist[i], e->mac, 6) == 0) {
                esp_wifi_deauth_sta(e->aid);
                s_blocked_client_evt = true; /* manager logs; no NVS in event task */
            }
        }
    }
}

static void on_ip_event(void *arg, esp_event_base_t base, int32_t id, void *data)
{
    (void)arg; (void)base;
    if (id == IP_EVENT_STA_GOT_IP) {
        s_sta_got_ip_evt = true;
        s_sta_got_ip_pending = true; /* IP change w/o disconnect counts too */
    } else if (id == IP_EVENT_STA_LOST_IP) {
        s_sta_got_ip_evt = false;
    } else if (id == IP_EVENT_ASSIGNED_IP_TO_CLIENT) {
        ip_event_assigned_ip_to_client_t *e = data;
        int slot = -1, oldest = 0;
        for (int i = 0; i < MAX_CLIENTS_CAP * 2; i++) {
            if (memcmp(s_clients[i].mac, e->mac, 6) == 0) { slot = i; break; }
            if (slot < 0 && s_clients[i].ip[0] == 0) slot = i;
            if (s_clients[i].seen_ms < s_clients[oldest].seen_ms) oldest = i;
        }
        if (slot < 0) slot = oldest; /* full: evict oldest, never drop new */
        {
            char lease_s[16];
            ip_str(e->ip.addr, lease_s, sizeof(lease_s));
            ESP_LOGI(TAG, "DHCP lease client=%s host=%s gw=%s dns=%s",
                     lease_s, e->hostname, s_st.ap_ip,
                     s_st.dns[0] ? s_st.dns : "(none)");
            strlcpy(s_st.last_lease_ip, lease_s, sizeof(s_st.last_lease_ip));
            strlcpy(s_st.last_lease_host, e->hostname,
                    sizeof(s_st.last_lease_host));
            s_st.last_lease_age_s = 0;
            s_last_lease_ms = now_ms();
        }
        if (slot >= 0) {
            char ip_s[16];
            ip_str(e->ip.addr, ip_s, sizeof(ip_s));
            portENTER_CRITICAL(&s_client_mux);
            memcpy(s_clients[slot].mac, e->mac, 6);
            strlcpy(s_clients[slot].ip, ip_s, sizeof(s_clients[slot].ip));
            strlcpy(s_clients[slot].host, e->hostname, sizeof(s_clients[slot].host));
            s_clients[slot].seen_ms = now_ms();
            portEXIT_CRITICAL(&s_client_mux);
        }
    }
}

/* ---------- probes ---------- */
/* Raw ICMP echo (no DNS), returns RTT ms or -1. */
static int icmp_echo_ms(const char *target, int timeout_ms)
{
    int s = socket(AF_INET, SOCK_RAW, IPPROTO_ICMP);
    if (s < 0) return -1;
    struct timeval tv = { .tv_sec = timeout_ms / 1000, .tv_usec = (timeout_ms % 1000) * 1000 };
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    uint8_t pkt[32] = {0};
    pkt[0] = 8; /* echo request */
    pkt[4] = 0x12; pkt[5] = 0x34; /* id */
    pkt[7] = 1;                   /* seq */
    uint32_t sum = 0;
    for (int i = 0; i < 32; i += 2) sum += (uint32_t)((pkt[i] << 8) | pkt[i + 1]);
    while (sum >> 16) sum = (sum & 0xFFFF) + (sum >> 16);
    uint16_t csum = (uint16_t)~sum;
    pkt[2] = csum >> 8; pkt[3] = csum & 0xFF;
    struct sockaddr_in dst = { .sin_family = AF_INET };
    dst.sin_addr.s_addr = inet_addr(target);
    int64_t t0 = esp_timer_get_time();
    if (sendto(s, pkt, sizeof(pkt), 0, (struct sockaddr *)&dst, sizeof(dst)) < 0) {
        close(s);
        return -1;
    }
    uint8_t buf[64];
    int n = recv(s, buf, sizeof(buf), 0);
    close(s);
    if (n < 28) return -1;
    /* IP header 20 bytes, ICMP type 0 = echo reply */
    if (buf[20] != 0) return -1;
    return (int)((esp_timer_get_time() - t0) / 1000);
}

/* DNS health: manual query to upstream DNS, no resolver dependency. */
static bool dns_probe_once(const char *dns_ip)
{
    if (!dns_ip[0]) return false;
    int s = socket(AF_INET, SOCK_DGRAM, 0);
    if (s < 0) return false;
    /* Force egress via STA (gateway DNS is on uplink side; an
       unbound socket could pick the AP netif and always fail). */
    if (s_st.sta_ip[0]) {
        struct sockaddr_in local = { .sin_family = AF_INET };
        local.sin_addr.s_addr = inet_addr(s_st.sta_ip);
        bind(s, (struct sockaddr *)&local, sizeof(local));
    }
    struct timeval tv = { .tv_sec = 0, .tv_usec = 650000 }; /* v1.6 fast */
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    uint8_t q[64];
    memset(q, 0, sizeof(q));
    q[0] = 0xAB; q[1] = 0xCD; q[2] = 0x01; /* RD */
    q[5] = 1;                              /* QDCOUNT */
    const char *name = "example.com";
    int o = 12;
    const char *p = name;
    while (*p) {
        const char *dot = strchr(p, '.');
        int len = dot ? (int)(dot - p) : (int)strlen(p);
        q[o++] = (uint8_t)len;
        memcpy(q + o, p, len);
        o += len;
        p += len + (dot ? 1 : 0);
    }
    q[o++] = 0;
    q[o++] = 0; q[o++] = 1; /* A */
    q[o++] = 0; q[o++] = 1; /* IN */
    struct sockaddr_in dst = { .sin_family = AF_INET, .sin_port = htons(53) };
    dst.sin_addr.s_addr = inet_addr(dns_ip);
    bool ok = false;
    if (sendto(s, q, o, 0, (struct sockaddr *)&dst, sizeof(dst)) == o) {
        uint8_t buf[256];
        int n = recv(s, buf, sizeof(buf), 0);
        int rcode = n > 12 ? (buf[3] & 0x0F) : -1;
        ok = n > 12 && buf[0] == 0xAB && buf[1] == 0xCD &&
             (buf[2] & 0x80) && rcode == 0 &&
             ((buf[6] << 8) | buf[7]) >= 1; /* real answer, not empty */
    }
    close(s);
    return ok;
}

/* v1.6.0 parallel lightweight probe bundle: one TCP SYN (rotating
   target) + one DNS query, single select wait <=650 ms. Non-
   disconnecting, no scan, no AP touch: invisible to clients. */
typedef struct { bool net_ok, dns_ok, gw_ok; bool net_unknown, dns_unknown; int rtt_ms, gw_rtt_ms; } probe_bundle_t;
static probe_bundle_t probe_bundle(const char *dns_ip, bool gw_leg)
{
    static const struct { const char *ip; int port; } targets[] = {
        {"1.1.1.1", 443}, {"8.8.8.8", 53}, {"9.9.9.9", 443},
    };
    static int target_idx;
    probe_bundle_t r = { .net_ok = false, .dns_ok = false, .gw_ok = false,
                         .rtt_ms = -1, .gw_rtt_ms = -1 };
    int ts = socket(AF_INET, SOCK_STREAM, 0);
    if (ts < 0) r.net_unknown = true; /* local failure != dead */
    int ds = dns_ip && dns_ip[0] ? socket(AF_INET, SOCK_DGRAM, 0) : -1;
    if (dns_ip && dns_ip[0] && ds < 0) r.dns_unknown = true;
    if (!dns_ip || !dns_ip[0]) r.dns_unknown = true;
    int is = gw_leg && s_st.gateway[0] ? socket(AF_INET, SOCK_RAW, IPPROTO_ICMP) : -1;
    int64_t t0 = esp_timer_get_time();
    if (ts >= 0) {
        fcntl(ts, F_SETFL, O_NONBLOCK);
        struct sockaddr_in dst = { .sin_family = AF_INET,
            .sin_port = htons((uint16_t)targets[target_idx].port) };
        dst.sin_addr.s_addr = inet_addr(targets[target_idx].ip);
        target_idx = (target_idx + 1) % 3;
        if (connect(ts, (struct sockaddr *)&dst, sizeof(dst)) == 0)
            r.net_ok = true;
    }
    uint8_t q[64];
    int qlen = 0;
    if (ds >= 0) {
        if (s_st.sta_ip[0]) {
            struct sockaddr_in local = { .sin_family = AF_INET };
            local.sin_addr.s_addr = inet_addr(s_st.sta_ip);
            bind(ds, (struct sockaddr *)&local, sizeof(local));
        }
        fcntl(ds, F_SETFL, O_NONBLOCK);
        memset(q, 0, sizeof(q));
        q[0] = 0xAB; q[1] = 0xCD; q[2] = 0x01; q[5] = 1;
        const char *name = "example.com";
        int o = 12;
        const char *pp = name;
        while (*pp) {
            const char *dot = strchr(pp, '.');
            int len = dot ? (int)(dot - pp) : (int)strlen(pp);
            q[o++] = (uint8_t)len;
            memcpy(q + o, pp, len);
            o += len;
            pp += len + (dot ? 1 : 0);
        }
        q[o++] = 0; q[o++] = 0; q[o++] = 1; q[o++] = 0; q[o++] = 1;
        qlen = o;
        struct sockaddr_in dst = { .sin_family = AF_INET,
                                   .sin_port = htons(53) };
        dst.sin_addr.s_addr = inet_addr(dns_ip);
        if (sendto(ds, q, qlen, 0, (struct sockaddr *)&dst,
                   sizeof(dst)) != qlen) {
            close(ds); ds = -1; r.dns_unknown = true;
        }
    }
    if (is >= 0) {
        fcntl(is, F_SETFL, O_NONBLOCK);
        uint8_t pkt[32] = {0};
        pkt[0] = 8; pkt[4] = 0x12; pkt[5] = 0x34; pkt[7] = 1;
        uint32_t sum = 0;
        for (int i = 0; i < 32; i += 2)
            sum += (uint32_t)((pkt[i] << 8) | pkt[i + 1]);
        while (sum >> 16) sum = (sum & 0xFFFF) + (sum >> 16);
        uint16_t csum = (uint16_t)~sum;
        pkt[2] = csum >> 8; pkt[3] = csum & 0xFF;
        struct sockaddr_in dst = { .sin_family = AF_INET };
        dst.sin_addr.s_addr = inet_addr(s_st.gateway);
        if (sendto(is, pkt, sizeof(pkt), 0,
                   (struct sockaddr *)&dst, sizeof(dst)) < 0) {
            close(is); is = -1;
        }
    }
    int64_t deadline = t0 + 450000; /* 400-500ms x3 detection */
    while ((!r.net_ok && ts >= 0) || (!r.dns_ok && ds >= 0) ||
           (!r.gw_ok && is >= 0)) {
        int64_t remain = deadline - esp_timer_get_time();
        if (remain <= 0) break;
        fd_set rf, wf;
        FD_ZERO(&rf); FD_ZERO(&wf);
        int mx = -1;
        if (ts >= 0 && !r.net_ok) { FD_SET(ts, &wf); mx = ts; }
        if (ds >= 0 && !r.dns_ok) { FD_SET(ds, &rf); if (ds > mx) mx = ds; }
        if (is >= 0 && !r.gw_ok) { FD_SET(is, &rf); if (is > mx) mx = is; }
        if (mx < 0) break;
        struct timeval tv = { .tv_sec = (long)(remain / 1000000),
                              .tv_usec = (long)(remain % 1000000) };
        if (select(mx + 1, &rf, &wf, NULL, &tv) <= 0) break;
        if (ts >= 0 && !r.net_ok && FD_ISSET(ts, &wf)) {
            int err = 0; socklen_t len = sizeof(err);
            getsockopt(ts, SOL_SOCKET, SO_ERROR, &err, &len);
            r.net_ok = err == 0;
            if (r.net_ok)
                r.rtt_ms = (int)((esp_timer_get_time() - t0) / 1000);
            close(ts); ts = -1;
        }
        if (ds >= 0 && !r.dns_ok && FD_ISSET(ds, &rf)) {
            uint8_t buf[256];
            int n = recv(ds, buf, sizeof(buf), 0);
            r.dns_ok = n > 12 && buf[0] == 0xAB && buf[1] == 0xCD &&
                       (buf[2] & 0x80) && (buf[3] & 0x0F) == 0 &&
                       ((buf[6] << 8) | buf[7]) >= 1;
            close(ds); ds = -1;
        }
        if (is >= 0 && !r.gw_ok && FD_ISSET(is, &rf)) {
            uint8_t buf[64];
            int n = recv(is, buf, sizeof(buf), 0);
            r.gw_ok = n >= 28 && buf[20] == 0;
            if (r.gw_ok)
                r.gw_rtt_ms = (int)((esp_timer_get_time() - t0) / 1000);
            close(is); is = -1;
        }
    }
    if (ts >= 0) close(ts);
    if (ds >= 0) close(ds);
    if (is >= 0) close(is);
    if (r.net_ok && r.rtt_ms < 0)
        r.rtt_ms = (int)((esp_timer_get_time() - t0) / 1000);
    return r;
}
/* Captive check: HTTP 204 expected from connectivity endpoint (IP literal). */
static int captive_check(void) /* 1 ok, 0 captive, -1 unknown */
{
    int s = socket(AF_INET, SOCK_STREAM, 0);
    if (s < 0) return -1;
    struct timeval tv = { .tv_sec = 1, .tv_usec = 200000 };
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    struct sockaddr_in dst = { .sin_family = AF_INET, .sin_port = htons(80) };
    dst.sin_addr.s_addr = inet_addr("142.250.72.14"); /* connectivitycheck host IP */
    fcntl(s, F_SETFL, O_NONBLOCK); /* bounded connect, never stall manager */
    if (connect(s, (struct sockaddr *)&dst, sizeof(dst)) != 0) {
        fd_set wf; FD_ZERO(&wf); FD_SET(s, &wf);
        struct timeval ctv = { .tv_sec = 1, .tv_usec = 200000 };
        int err = 0; socklen_t elen = sizeof(err);
        if (select(s + 1, NULL, &wf, NULL, &ctv) <= 0 ||
            getsockopt(s, SOL_SOCKET, SO_ERROR, &err, &elen) != 0 ||
            err != 0) { close(s); return -1; }
    }
    fcntl(s, F_SETFL, 0);
    const char *req = "GET /generate_204 HTTP/1.0\r\nHost: connectivitycheck.gstatic.com\r\n\r\n";
    send(s, req, strlen(req), 0);
    char buf[128];
    int n = recv(s, buf, sizeof(buf) - 1, 0);
    close(s);
    if (n <= 0) return -1;
    buf[n] = 0;
    if (strstr(buf, " 204")) return 1;
    if (strstr(buf, " 200") || strstr(buf, " 30")) return 0;
    return -1;
}

/* ---------- candidate selection ---------- */
/* neighbours_on_channel replaced by weighted congestion (v1.2.0):
   neighbours_equiv() above — RSSI x overlap, own AP excluded. */

/* Reset history if this slot now holds a different SSID than the one
   the EWMA was earned on; seed success from persisted ok/fail. */
static void ensure_hist(int idx)
{
    if (idx < 0 || idx >= MAX_UPLINKS) return;
    if (!s_hist_updated_ms[idx] ||
        strcmp(s_hist_ssid[idx], g_cfg.uplinks[idx].ssid) != 0) {
        logic_hist_init(&s_hist[idx], g_cfg.uplinks[idx].ok_count,
                        g_cfg.uplinks[idx].fail_count);
        strlcpy(s_hist_ssid[idx], g_cfg.uplinks[idx].ssid,
                sizeof(s_hist_ssid[idx]));
        s_hist_updated_ms[idx] = now_ms();
        s_last_explore_ms[idx] = 0;
    }
}

static void effective_hist(int idx, uplink_hist_t *out)
{
    ensure_hist(idx);
    uint32_t age_s = s_hist_updated_ms[idx]
        ? (now_ms() - s_hist_updated_ms[idx]) / 1000 : 0;
    logic_hist_decayed(&s_hist[idx], age_s, out);
    /* v1.6.2: throughput EWMA expires ~30 min after its own last
       sample (separate clock: probe EWMA updates must not keep a
       stale low-demand rate alive as capacity evidence). */
    if (out->tp_updated_ms &&
        now_ms() - out->tp_updated_ms > 1800000u) {
        out->throughput_kbps_ewma = 0;
        out->tp_saturated = false;
    }
}

/* Candidate score from scan RSSI/channel + measured history. Internet
   is predicted from probe-success history (proven-good candidate is
   not penalised vs the live uplink's confirmed internet). */
static int candidate_score_ex(int idx, bool *visible, int *rssi_out,
                              int *chan_out, logic_score_parts_t *parts)
{
    uplink_cfg_t *u = &g_cfg.uplinks[idx];
    int best_rssi = -100, best_chan = 0;
    for (int i = 0; i < s_scan_count; i++) {
        if (is_own_ap_bssid(s_scan[i].bssid)) continue; /* never score own AP */
        if (strcmp((char *)s_scan[i].ssid, u->ssid) == 0 && s_scan[i].rssi > best_rssi) {
            best_rssi = s_scan[i].rssi;
            best_chan = s_scan[i].primary;
        }
    }
    bool fresh = s_scan_done_ms && now_ms() - s_scan_done_ms < 600000;
    if (!fresh) best_rssi = -100;
    if (visible) *visible = best_rssi > -100;
    if (rssi_out) *rssi_out = best_rssi;
    if (chan_out) *chan_out = best_chan;
    if (parts) memset(parts, 0, sizeof(*parts));
    if (best_rssi <= -100) return 0;
    uplink_hist_t h;
    effective_hist(idx, &h);
    int internet = -1;
    /* v1.5.3: >=55 predicts internet (was >=80: seeded history caps
       ~72, so candidates ALWAYS lost 5 pts vs live uplink's 10 and
       could never win). Dead history (<40) still predicts 0. */
    if (h.samples > 0 && h.success_pct_ewma >= 55) internet = 1;
    else if (h.samples > 0 && h.success_pct_ewma >= 0 &&
             h.success_pct_ewma < 40) internet = 0;
    logic_score_input_t in = {
        .rssi = best_rssi, .channel = best_chan,
        .current_channel = s_st.channel,
        .neighbours = neighbours_equiv(best_chan, u->ssid),
        .internet_ok = internet, .priority = u->priority,
        .metered = u->metered, .hist = &h,
    };
    return logic_score_ex(&in, parts);
}

static int candidate_score(int idx, bool *visible, int *rssi_out, int *chan_out)
{
    return candidate_score_ex(idx, visible, rssi_out, chan_out, NULL);
}

static int pick_best_candidate_ex(int exclude, bool allow_invisible)
{
    int best = -1, best_score = 0, best_tp = -1, best_rssi = -100;
    uint32_t now = now_ms();
    for (int i = 0; i < MAX_UPLINKS; i++) {
        uplink_cfg_t *u = &g_cfg.uplinks[i];
        if (!u->ssid[0] || !u->enabled || i == exclude) continue;
        if (!time_reached(now, s_cooldown_until[i])) continue;
        bool vis; int cand_rssi = -100;
        logic_score_parts_t parts;
        int score = candidate_score_ex(i, &vis, &cand_rssi, NULL, &parts);
        if (!vis) {
            if (!allow_invisible) continue;
            if (u->last_rssi >= -88 && u->last_rssi <= -30) {
                /* v1.5.3: scan missed it (or boot scan failed): rank by
                   last known RSSI/channel + history, not a flat tie
                   that first index always won (boot trapped on [0]). */
                uplink_hist_t h; effective_hist(i, &h);
                int internet = (h.samples > 0 &&
                                h.success_pct_ewma >= 55) ? 1 : -1;
                logic_score_input_t in = {
                    .rssi = u->last_rssi,
                    .channel = u->last_channel ? u->last_channel : 6,
                    .current_channel = s_st.channel, .neighbours = 2,
                    .internet_ok = internet, .priority = u->priority,
                    .metered = u->metered, .hist = &h,
                };
                score = logic_score_ex(&in, &parts);
                cand_rssi = u->last_rssi;
            } else {
                score = 5 + u->priority; /* never seen: last resort */
                parts.throughput = 0;
            }
        }
        if (logic_rank_better(score, parts.throughput, cand_rssi,
                              best_score, best_tp, best_rssi)) {
            best_score = score;
            best_tp = parts.throughput;
            best_rssi = cand_rssi;
            best = i;
        }
    }
    return best;
}

static int pick_best_candidate(int exclude)
{
    return pick_best_candidate_ex(exclude, true);
}

/* v1.6.0 emergency escape: cache/scan-history only, NO scan in
   emergency path. Same-channel candidate gets decisive bonus:
   phone never moves channel, failover stays ~1.5-2.8s instead of
   3-8s. v1.6.2: pass-2 cooldown-ignore ONLY for fast-escape
   faults (WAN/gateway/uplink-lost/DHCP-dead, or connect failure).
   Ignoring cooldown for client_path/dns faults caused the
   UplinkA<->UplinkB ping-pong (switch 390 s, back 454 s). */
static int pick_escape_candidate_ex(int exclude, bool ignore_cooldown)
{
    /* v1.6.4 bounded escape: pass 0 viable+not cooled, pass 1
       cooldown ignored but hopeless (RSSI<=-85, e.g. UplinkC -90)
       and dhcp-dead-cooled still skipped, pass 2 anything (no
       other path). Last-good gets decisive bonus: return there
       first instead of wandering H->UplinkC->UplinkA (~40 s). */
    int best = -1, best_score = -1000;
    uint32_t now = now_ms();
    int passes = ignore_cooldown ? 3 : 1;
    for (int pass = 0; pass < passes && best < 0; pass++) {
        for (int i = 0; i < MAX_UPLINKS; i++) {
            uplink_cfg_t *u = &g_cfg.uplinks[i];
            if (!u->ssid[0] || !u->enabled || i == exclude) continue;
            bool vis; int cand_rssi = -100, cand_chan = 0;
            int score = candidate_score_ex(i, &vis, &cand_rssi,
                                           &cand_chan, NULL);
            if (!vis) {
                cand_rssi = u->last_rssi;
                cand_chan = u->last_channel;
                score = 40 + (cand_rssi > -100 ? (cand_rssi + 90) / 2 : 0)
                        + u->priority;
            }
            bool cooled = !time_reached(now, s_cooldown_until[i]);
            bool dhcp_cooled =
                !time_reached(now, s_dhcp_dead_until[i]);
            if (!logic_escape_candidate_allowed(
                    pass, cand_rssi, i == s_last_good_idx,
                    cooled, dhcp_cooled))
                continue;
            if (cand_chan > 0 && cand_chan == s_st.channel)
                score += 25; /* same-channel decisive bonus */
            if (i == s_last_good_idx) score += 40; /* return first */
            if (i == s_previous || i == s_validate_prev) score += 5;
            if (u->metered) score -= 12;
            if (score > best_score) { best_score = score; best = i; }
        }
    }
    return best;
}

static int pick_escape_candidate(int exclude)
{
    /* Default: cooldown respected (conservative stay-put). */
    return pick_escape_candidate_ex(exclude, false);
}

static void connect_to_ex(int idx, const char *reason, bool allow_bssid_pin)
{
    if (idx < 0 || idx >= MAX_UPLINKS) return;
    char ssid[33], password[65];
    bool hidden, enabled;
    config_lock();
    strlcpy(ssid, g_cfg.uplinks[idx].ssid, sizeof(ssid));
    strlcpy(password, g_cfg.uplinks[idx].password, sizeof(password));
    hidden = g_cfg.uplinks[idx].hidden;
    enabled = g_cfg.uplinks[idx].enabled;
    config_unlock();
    if (!ssid[0] || !enabled) return;
    if (s_scan_running) { /* scan-stop before connect */
        esp_wifi_scan_stop();
        s_scan_running = false;
        s_st.scanning = false;
        strlcpy(s_scan_state, "idle", sizeof(s_scan_state));
    }
    if (s_st.current_uplink != idx) s_previous = s_st.current_uplink;
    if (strcmp(reason, "explore_faster_unknown") != 0)
        s_explore_prev = -1; /* any other move cancels trial-return */
    s_connecting = idx;
    s_connect_started_ms = now_ms();
    s_switch_start_ms = now_ms();
    s_switch_from_channel = s_st.channel;
    s_st.deauth_done = false;
    s_assoc_ms = 0;
    s_last_disconnect_reason = 0; /* clear per attempt */
    s_disconnect_evt_ms = 0;
    s_connect_bssid_pinned = false;
    /* s_rollback_done intentionally NOT reset here: one rollback per episode. */
    snprintf(s_st.last_switch_reason, sizeof(s_st.last_switch_reason), "%s", reason);
    s_st.internet_ok = false;
    s_st.captive_suspected = false;
    wifi_config_t sta = {0};
    strlcpy((char *)sta.sta.ssid, ssid, sizeof(sta.sta.ssid));
    strlcpy((char *)sta.sta.password, password, sizeof(sta.sta.password));
    sta.sta.scan_method = WIFI_FAST_SCAN;
    sta.sta.sort_method = WIFI_CONNECT_AP_BY_SIGNAL;
    sta.sta.pmf_cfg.capable = true;
    sta.sta.pmf_cfg.required = false;
    if (hidden) sta.sta.scan_method = WIFI_ALL_CHANNEL_SCAN;
    /* BSSID pin ONLY from a fresh (<60 s) scan and only when authmode is
       compatible with the saved password (open vs secured, no enterprise/
       WEP pin for a PSK network). Stale pins caused ghost connects. */
    int best_rssi = -100;
    if (allow_bssid_pin && s_scan_done_ms &&
        now_ms() - s_scan_done_ms < 60000) {
        for (int i = 0; i < s_scan_count; i++) {
            if (is_own_ap_bssid(s_scan[i].bssid)) continue; /* never pin own AP */
            if (strcmp((char *)s_scan[i].ssid, ssid) != 0) continue;
            int auth = (int)s_scan[i].authmode;
            bool auth_ok = password[0]
                ? (auth != WIFI_AUTH_OPEN && auth != WIFI_AUTH_WEP &&
                   auth != WIFI_AUTH_WPA2_ENTERPRISE)
                : (auth == WIFI_AUTH_OPEN);
            if (!auth_ok) continue;
            if (s_scan[i].rssi > best_rssi) {
                best_rssi = s_scan[i].rssi;
                memcpy(sta.sta.bssid, s_scan[i].bssid, 6);
                sta.sta.bssid_set = true;
                sta.sta.channel = s_scan[i].primary;
                s_connect_bssid_pinned = true;
            }
        }
    }
    if (!s_connect_bssid_pinned && s_cache_bssid_ms[idx] &&
        now_ms() - s_cache_bssid_ms[idx] < 86400000u &&
        g_cfg.uplinks[idx].last_channel >= 1 &&
        g_cfg.uplinks[idx].last_channel <= 14 && !hidden) {
        /* v1.5.0: last successful BSSID (<24h) + known channel:
           fast gentle reconnect, no all-channel blast. Unpinned
           retry still protects against a stale pin. */
        memcpy(sta.sta.bssid, s_cache_bssid[idx], 6);
        sta.sta.bssid_set = true;
        sta.sta.channel = g_cfg.uplinks[idx].last_channel;
        s_connect_bssid_pinned = true;
    } else if (!s_connect_bssid_pinned && !hidden &&
               g_cfg.uplinks[idx].last_channel >= 1 &&
               g_cfg.uplinks[idx].last_channel <= 14) {
        sta.sta.channel = g_cfg.uplinks[idx].last_channel; /* hint only */
    }
    {
        bool emergency_reason =
            strcmp(reason, "internet_dead") == 0 ||
            strcmp(reason, "uplink_lost") == 0 ||
            strcmp(reason, "client_path_dead") == 0 ||
            strcmp(reason, "dns_dead_escape") == 0 ||
            strcmp(reason, "validation_rollback") == 0 ||
            strcmp(reason, "failover") == 0 ||
            strcmp(reason, "same_uplink_retry") == 0 ||
            strcmp(reason, "retry_only_uplink") == 0;
        /* Fast-fail stale pin 1.2s, emergency assoc+DHCP cap 4s;
           boot/user/opportunistic keep gentle 10/20s timeout. */
        s_connect_deadline_ms = emergency_reason
            ? now_ms() + (s_connect_bssid_pinned ? 1200 : 4000)
            : 0;
    }
    /* v1.6.4 optimistic cached lease: exact BSSID match + age
       gate -> dhcpc STOPPED + static IP, so esp_netif posts
       GOT_IP immediately on assoc (no ~2.2 s DORA ping-check).
       Otherwise ensure dhcpc will run (INIT if netif down). */
    s_optimistic_idx = -1;
    s_optimistic_validated = false;
    s_optimistic_validate_until_ms = 0;
    s_dhcpc_kick_done = false;
    {
        lease_cache_t *lc = &s_lease[idx];
        bool bssid_match = sta.sta.bssid_set &&
            memcmp(sta.sta.bssid, lc->bssid, 6) == 0;
        uint32_t age_s = lc->saved_ms
            ? (now_ms() - lc->saved_ms) / 1000 : 999999;
        if (lc->valid && logic_lease_cache_usable(
                bssid_match, ntohl(lc->ip), ntohl(lc->mask),
                ntohl(lc->gw), age_s, 0)) {
            esp_netif_dhcpc_stop(s_sta_netif); /* resets ip_info */
            esp_netif_ip_info_t ip = {0};
            ip.ip.addr = lc->ip; ip.netmask.addr = lc->mask;
            ip.gw.addr = lc->gw;
            if (esp_netif_set_ip_info(s_sta_netif, &ip) == ESP_OK) {
                esp_netif_dns_info_t d = {0};
                d.ip.u_addr.ip4.addr = lc->dns ? lc->dns : lc->gw;
                esp_netif_set_dns_info(s_sta_netif,
                                       ESP_NETIF_DNS_MAIN, &d);
                d.ip.u_addr.ip4.addr = lc->dns2 ? lc->dns2 : lc->gw;
                esp_netif_set_dns_info(s_sta_netif,
                                       ESP_NETIF_DNS_BACKUP, &d);
                s_optimistic_idx = idx;
                s_last_net_ok = false; /* stale proof must not
                                          validate the lease */
                char dmsg[96];
                snprintf(dmsg, sizeof(dmsg),
                    "cached lease optimistic %.20s age=%us dhcp skipped",
                    ssid, (unsigned)age_s);
                faultlog_add("lease", dmsg);
            }
        }
        if (s_optimistic_idx < 0) {
            esp_netif_dhcp_status_t dst;
            if (esp_netif_dhcpc_get_status(s_sta_netif, &dst) == ESP_OK &&
                dst == ESP_NETIF_DHCP_STOPPED)
                esp_netif_dhcpc_start(s_sta_netif); /* INIT if down */
        }
    }
    esp_err_t derr = esp_wifi_disconnect();
    esp_err_t cerr = esp_wifi_set_config(WIFI_IF_STA, &sta);
    if (cerr != ESP_OK) {
        char d[56];
        snprintf(d, sizeof(d), "STA set_config FAILED %s ssid=%.20s",
                 esp_err_to_name(cerr), ssid);
        faultlog_add("uplink_fail", d);
        s_connect_failed_evt = true; /* manager fails over, no blind connect */
        return;
    }
    esp_err_t err = esp_wifi_connect();
    if (err != ESP_OK || derr != ESP_OK) {
        char d[56];
        snprintf(d, sizeof(d), "connect=%s disconnect=%s ssid=%.16s",
                 esp_err_to_name(err), esp_err_to_name(derr), ssid);
        faultlog_add("uplink_fail", d);
        if (err != ESP_OK) s_connect_failed_evt = true;
    }
    ESP_LOGI(TAG, "connecting to '%s' (%s%s) err=%s", ssid, reason,
             s_connect_bssid_pinned ? ", bssid-pinned" : ", unpinned",
             esp_err_to_name(err));
    led_set_state(3);
}

static void connect_to(int idx, const char *reason)
{
    s_unpinned_retry_done = false;
    connect_to_ex(idx, reason, true);
}

static void on_uplink_success(int idx)
{
    if (memcmp(s_current_bssid, "\0\0\0\0\0\0", 6) != 0) {
        memcpy(s_cache_bssid[idx], s_current_bssid, 6);
        s_cache_bssid_ms[idx] = now_ms();
    }
    uint32_t gap = now_ms() - s_connect_started_ms;
    s_st.last_switch_gap_ms = gap;
    s_st.switch_count++;
    s_last_switch_ms = now_ms();
    s_st.current_uplink = idx;
    s_rollback_done = false;
    s_escape_episode_start_ms = 0; /* episode over: got IP */
    config_lock();
    strlcpy(s_st.current_ssid, g_cfg.uplinks[idx].ssid, sizeof(s_st.current_ssid));
    g_cfg.uplinks[idx].ok_count++;
    g_cfg.uplinks[idx].last_rssi = (int8_t)s_st.rssi;
    g_cfg.uplinks[idx].last_channel = (uint8_t)s_st.channel;
    config_unlock();
    /* attempts kept: decayed in manager after 30 min stable */
    s_probe_fail_streak = 0;
    s_streak_fw_pps = 0;
    s_dead_since_ms = 0;
    s_dead_confirm_stage = 0;
    s_same_retry_count = 0;
    s_same_retry_ms = 0;
    /* Post-switch validation: got-IP is not proof of internet. Probe
       immediately; if confirm probes fail within 15 s and a previous
       uplink exists, roll back fast (emergency path) instead of
       sitting on a dead-but-associated uplink. */
    s_validate_idx = idx;
    s_validate_prev = (s_previous >= 0 && s_previous != idx) ? s_previous : -1;
    s_validate_until_ms = now_ms() + 15000;
    s_probe_due = true;
    /* Ping-pong cooldown: A->B->A within 10 min cools B down 5 min so
       auto-switch stops flapping (pin/temp-pin exempt). */
    if (s_hist_idx[1] == idx && s_hist_idx[0] >= 0 &&
        s_hist_idx[0] != idx && now_ms() - s_hist_ms[1] < 600000 &&
        g_cfg.pin_index < 0 && s_temp_pin < 0) {
        s_cooldown_until[s_hist_idx[0]] = now_ms() + 300000;
        faultlog_add("ping_pong", "A-B-A switch flap: other uplink cooled 5min");
    }
    s_hist_idx[3] = s_hist_idx[2]; s_hist_ms[3] = s_hist_ms[2];
    s_hist_idx[2] = s_hist_idx[1]; s_hist_ms[2] = s_hist_ms[1];
    s_hist_idx[1] = s_hist_idx[0]; s_hist_ms[1] = s_hist_ms[0];
    s_hist_idx[0] = idx; s_hist_ms[0] = now_ms();
    char detail[96];
    snprintf(detail, sizeof(detail), "to %s gap %ums (%s)",
             g_cfg.uplinks[idx].ssid, (unsigned)gap, s_st.last_switch_reason);
    faultlog_add("switch", detail);
    if (now_ms() - s_last_history_save_ms > 600000) {
        s_last_history_save_ms = now_ms();
        config_save();
    }
    led_set_state(2);
}

static void on_uplink_failure(int idx, const char *why)
{
    if (idx < 0 || idx >= MAX_UPLINKS) return;
    ensure_hist(idx);
    logic_hist_disconnect(&s_hist[idx]); /* reliability EWMA drops */
    s_hist_updated_ms[idx] = now_ms();
    config_lock();
    g_cfg.uplinks[idx].fail_count++;
    config_unlock();
    s_attempts[idx]++;
    /* v1.3.1: min 60 s, escalating. Old 1 s cooldown + attempts
       reset on every success = flap loop in the board log. */
    uint32_t backoff =
        (uint32_t)logic_failure_cooldown_s(s_attempts[idx]) * 1000;
    /* auth failure: long cooldown, never hammer, never delete */
    if (logic_terminal_disconnect(s_last_disconnect_reason))
        backoff = 600000;
    /* Single enabled uplink: never poison it with a long cooldown —
       there is nothing to fail over to. Cap at 30 s. */
    {
        int enabled_n = 0;
        for (int i = 0; i < MAX_UPLINKS; i++)
            if (g_cfg.uplinks[i].ssid[0] && g_cfg.uplinks[i].enabled)
                enabled_n++;
        if (enabled_n <= 1 && backoff > 30000) backoff = 30000;
    }
    s_cooldown_until[idx] = now_ms() + jitter_ms(backoff);
    if (strcmp(why, "dhcp_dead") == 0)
        s_dhcp_dead_until[idx] = now_ms() + 600000; /* 10 min */
    if (idx == s_trial_idx) {
        /* Trial uplink failed outright: no verdict, no re-trial for
           1 h (general failover cooldown above still applies). */
        s_trial_cooldown_until[idx] = now_ms() + 3600000;
        s_trial_idx = -1;
        s_trial_prev = -1;
        faultlog_add("reeval", "trial failed, rollback via failover");
    }
    char detail[96];
    snprintf(detail, sizeof(detail), "%s failed: %s, cooldown %us",
             g_cfg.uplinks[idx].ssid, why, (unsigned)(backoff / 1000));
    faultlog_add("uplink_fail", detail);
    /* Persist ok/fail across reboot (throttled): history must
       survive so a flapping uplink stays distrusted after OTA. */
    if (now_ms() - s_last_fail_save_ms > 60000) {
        s_last_fail_save_ms = now_ms();
        s_last_history_save_ms = now_ms();
        config_save(); /* one save covers fail+history counters */
    } else if (now_ms() - s_last_history_save_ms > 600000) {
        s_last_history_save_ms = now_ms();
        config_save();
    }
}

/* ---------- scan ---------- */
static int enabled_uplink_count(void)
{
    int n = 0;
    for (int i = 0; i < MAX_UPLINKS; i++)
        if (g_cfg.uplinks[i].ssid[0] && g_cfg.uplinks[i].enabled) n++;
    return n;
}

static int client_seen_age_s(void)
{
    if (!s_last_client_seen_ms) return -1;
    return (int)((now_ms() - s_last_client_seen_ms) / 1000);
}
static bool start_scan_ex(bool full, bool user_requested)
{
    if (s_scan_running || s_connecting >= 0) return false;
    /* v1.6.1: recheck LIVE sta list at scan start (cached count
       can lag a join). No scan with clients, no auto scan if a
       client was seen in last 5 min, dead uplink is no bypass.
       Setup-mode user scan only exception. */
    {
        wifi_sta_list_t live = {0};
        int live_clients = esp_wifi_ap_get_sta_list(&live) == ESP_OK
                               ? live.num : s_st.ap_clients;
        if (live_clients > 0) s_last_client_seen_ms = now_ms();
        if (!logic_scan_allowed(live_clients, client_seen_age_s(),
                                user_requested, false,
                                !g_cfg.configured)) {
            strlcpy(s_scan_state, "busy", sizeof(s_scan_state));
            strlcpy(s_scan_error,
                    live_clients > 0
                        ? "clients connected: scan blocked to protect internet"
                        : "client seen recently: auto scan deferred",
                    sizeof(s_scan_error));
            return false;
        }
    }
    /* Scan allowed in safe mode and setup: it is how you recover. */
    /* Country is applied once (cached) by apply_country(); a scan
       must never reset it via set_country_code, which bypassed the
       PK manual domain and switched PHY data under the running AP. */
    apply_country();
    wifi_scan_config_t cfg = {0};
    cfg.show_hidden = true;
    cfg.scan_type = WIFI_SCAN_TYPE_ACTIVE;
    cfg.home_chan_dwell_time = 30;
    if (full) {
        cfg.scan_time.active.min = 60;
        cfg.scan_time.active.max = 200;
    } else {
        /* Targeted refresh: saved/current channels + 1/6/11 only, short dwell. */
        cfg.scan_time.active.min = 60; /* v1.5.5: 30ms missed -78 APs */
        cfg.scan_time.active.max = 100;
        uint16_t bitmap = (1u << 1) | (1u << 6) | (1u << 11);
        if (s_st.channel >= 1 && s_st.channel <= 14)
            bitmap |= (uint16_t)(1u << s_st.channel);
        for (int i = 0; i < MAX_UPLINKS; i++) {
            int ch = g_cfg.uplinks[i].last_channel;
            if (g_cfg.uplinks[i].ssid[0] && ch >= 1 && ch <= 14)
                bitmap |= (uint16_t)(1u << ch);
        }
        cfg.channel_bitmap.ghz_2_channels = bitmap;
        cfg.channel_bitmap.ghz_5_channels = 1; /* bypass 5 GHz (ESP32 has none) */
    }
    esp_err_t serr = esp_wifi_scan_start(&cfg, false);
    if (serr == ESP_OK) {
        s_scan_running = true;
        s_st.scanning = true;
        s_last_scan_ms = now_ms();
        s_scan_started_ms = now_ms();
        strlcpy(s_scan_state, "running", sizeof(s_scan_state));
        s_scan_error[0] = 0;
        ESP_LOGI(TAG, "scan started gen=%u full=%d",
                 (unsigned)s_scan_generation, full);
        return true;
    }
    ESP_LOGE(TAG, "scan_start failed: %s", esp_err_to_name(serr));
    strlcpy(s_scan_state, "error", sizeof(s_scan_state));
    snprintf(s_scan_error, sizeof(s_scan_error), "scan_start %s",
             esp_err_to_name(serr));
    faultlog_add("scan_fail", s_scan_error);
    return false;
}

static bool start_scan(bool full) { return start_scan_ex(full, false); }

scan_req_t wifi_mgr_request_scan(bool full)
{
    if (s_scan_running || s_scan_requested)
        return SCAN_COALESCED; /* coalesce: caller polls the running scan */
    if (s_connecting >= 0) return SCAN_BUSY_CONNECTING;
    /* v1.6.1 user scan: only with no clients (setup excepted),
       else busy - scanning drops phone internet on single radio. */
    {
        wifi_sta_list_t live = {0};
        int live_clients = esp_wifi_ap_get_sta_list(&live) == ESP_OK
                               ? live.num : s_st.ap_clients;
        if (!logic_scan_allowed(live_clients, client_seen_age_s(),
                                true, false, !g_cfg.configured)) {
            strlcpy(s_scan_state, "busy", sizeof(s_scan_state));
            strlcpy(s_scan_error,
                    "clients connected: scan blocked to protect internet",
                    sizeof(s_scan_error));
            return SCAN_BUSY_CLIENTS;
        }
    }
    uint32_t now = now_ms();
    if (s_last_scan_request_ms && now - s_last_scan_request_ms < 10000)
        return SCAN_RATE_LIMITED; /* scan-storm rate limit */
    s_last_scan_request_ms = now;
    s_scan_generation++;
    strlcpy(s_scan_state, "queued", sizeof(s_scan_state));
    s_scan_requested = true;
    s_scan_full = full;
    return SCAN_QUEUED;
}

bool wifi_mgr_use_now(int index)
{
    if (g_safe_mode) return false;
    if (index < 0 || index >= MAX_UPLINKS || !g_cfg.uplinks[index].ssid[0] ||
        !g_cfg.uplinks[index].enabled) return false;
    s_rollback_done = false;
    s_use_now_request = index;
    s_temp_pin_until_ms = now_ms() + 3600000; /* temp pin expires 60 min */
    return true;
}

bool wifi_mgr_set_pin(int index)
{
    if (index < -1 || index >= MAX_UPLINKS) return false;
    if (index >= 0 && (!g_cfg.uplinks[index].ssid[0] ||
                       !g_cfg.uplinks[index].enabled)) return false;
    app_config_t *cand = config_candidate_begin();
    cand->pin_index = (int8_t)index;
    if (!config_candidate_commit()) return false; /* live config untouched */
    s_temp_pin = -1;
    s_temp_pin_until_ms = 0;
    if (index >= 0 && index != s_st.current_uplink && !g_safe_mode) {
        s_rollback_done = false;
        s_use_now_request = index;
    }
    return true;
}

bool wifi_mgr_forget_uplink(int index)
{
    if (index < 0 || index >= MAX_UPLINKS) return false;
    app_config_t *cand = config_candidate_begin();
    memset(&cand->uplinks[index], 0, sizeof(uplink_cfg_t));
    if (cand->pin_index == index) cand->pin_index = -1;
    if (!config_candidate_commit()) return false;
    s_cooldown_until[index] = 0;
    s_attempts[index] = 0;
    s_hist_ssid[index][0] = 0; /* history belongs to forgotten SSID */
    s_hist_updated_ms[index] = 0;
    if (s_explore_prev == index) s_explore_prev = -1;
    if (s_trial_idx == index || s_trial_prev == index) {
        s_trial_idx = -1; s_trial_prev = -1; /* no verdict on a ghost */
    }
    s_trial_cooldown_until[index] = 0;
    if (s_temp_pin == index) { s_temp_pin = -1; s_temp_pin_until_ms = 0; }
    if (s_previous == index) s_previous = -1;
    if (s_use_now_request == index) s_use_now_request = -1;
    /* Ghost uplink: forgetting the connecting/current uplink must
       disconnect it, not leave the radio joined to a deleted network. */
    if (s_connecting == index || s_st.current_uplink == index) {
        s_connecting = -1;
        s_st.current_uplink = -1;
        s_st.current_ssid[0] = 0;
        s_st.internet_ok = false;
        esp_wifi_disconnect();
    }
    return true;
}

bool wifi_mgr_set_uplink_enabled(int index, bool enabled)
{
    if (index < 0 || index >= MAX_UPLINKS || !g_cfg.uplinks[index].ssid[0])
        return false;
    app_config_t *cand = config_candidate_begin();
    cand->uplinks[index].enabled = enabled ? 1 : 0;
    if (!enabled && cand->pin_index == index) cand->pin_index = -1;
    if (!config_candidate_commit()) return false;
    if (!enabled) {
        if (s_trial_idx == index || s_trial_prev == index) {
            s_trial_idx = -1; s_trial_prev = -1;
        }
        if (s_temp_pin == index) { s_temp_pin = -1; s_temp_pin_until_ms = 0; }
        if (s_use_now_request == index) s_use_now_request = -1;
        if (s_connecting == index || s_st.current_uplink == index) {
            s_connecting = -1;
            s_st.current_uplink = -1;
            s_st.current_ssid[0] = 0;
            s_st.internet_ok = false;
            esp_wifi_disconnect();
        }
    } else {
        s_cooldown_until[index] = 0;
    }
    return true;
}

bool wifi_mgr_kick_client(const uint8_t mac[6])
{
    wifi_sta_list_t list;
    if (esp_wifi_ap_get_sta_list(&list) != ESP_OK) return false;
    (void)list;
    uint16_t aid = 0;
    if (esp_wifi_ap_get_sta_aid(mac, &aid) == ESP_OK && aid > 0)
        return esp_wifi_deauth_sta(aid) == ESP_OK;
    return false;
}

/* ---------- antenna test ---------- */
static void antenna_task(void *arg)
{
    (void)arg;
    s_ant_running = true;
    int samples = 0, rssi_sum = 0, rssi_min = 0, rssi_max = -100;
    int ping_ok = 0, ping_sum = 0, ping_n = 0;
    for (int i = 0; i < 60; i++) {
        wifi_ap_record_t ap;
        if (esp_wifi_sta_get_ap_info(&ap) == ESP_OK) {
            rssi_sum += ap.rssi;
            if (samples == 0 || ap.rssi < rssi_min) rssi_min = ap.rssi;
            if (ap.rssi > rssi_max) rssi_max = ap.rssi;
            samples++;
        }
        if (s_st.gateway[0]) {
            int ms = icmp_echo_ms(s_st.gateway, 700);
            ping_n++;
            if (ms >= 0) { ping_ok++; ping_sum += ms; }
        }
        vTaskDelay(pdMS_TO_TICKS(1000));
    }
    char esc_ssid[128];
    esc(esc_ssid, sizeof(esc_ssid), s_st.current_ssid);
    snprintf(s_ant_result, sizeof(s_ant_result),
             "{\"running\":false,\"runs\":[{\"rssi_avg\":%d,\"rssi_min\":%d,\"rssi_max\":%d,"
             "\"ping_avg_ms\":%d,\"ping_loss_pct\":%d,\"channel\":%d,\"ssid\":\"%s\"}]}",
             samples ? rssi_sum / samples : 0, rssi_min, rssi_max,
             ping_ok ? ping_sum / ping_ok : -1,
             ping_n ? (ping_n - ping_ok) * 100 / ping_n : 100,
             s_st.channel, esc_ssid);
    faultlog_add("antenna_test", s_ant_result);
    s_ant_running = false;
    vTaskDelete(NULL);
}

bool wifi_mgr_antenna_test_start(void)
{
    if (s_ant_running) return false; /* single-shot */
    s_ant_running = true; /* set before create: no double-start race */
    snprintf(s_ant_result, sizeof(s_ant_result), "{\"running\":true,\"runs\":[]}");
    if (xTaskCreatePinnedToCore(antenna_task, "antenna", 4096, NULL, 3,
                                NULL, 1) != pdPASS) {
        s_ant_running = false;
        snprintf(s_ant_result, sizeof(s_ant_result),
                 "{\"running\":false,\"error\":\"could not start test\",\"runs\":[]}");
        return false;
    }
    return true;
}

int wifi_mgr_antenna_json(char *buf, size_t cap)
{
    return snprintf(buf, cap, "%s", s_ant_result);
}

/* ---------- JSON views ---------- */
static void esc(char *dst, size_t cap, const char *src)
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

int wifi_mgr_scan_results_json(char *buf, size_t cap)
{
    /* Sort strongest-first, dedupe by SSID (keep strongest), filter our
       own AP, label hidden networks. State+generation let the UI poll
       one scan to completion instead of guessing with a fixed delay. */
    int idx[SCAN_MAX], m = 0;
    char own_ssid[33] = "";
    wifi_config_t apcfg = {0};
    if (esp_wifi_get_config(WIFI_IF_AP, &apcfg) == ESP_OK)
        strlcpy(own_ssid, (char *)apcfg.ap.ssid, sizeof(own_ssid));
    for (int i = 0; i < s_scan_count && i < SCAN_MAX; i++) {
        const char *ssid = (char *)s_scan[i].ssid;
        if (ssid[0] && own_ssid[0] && strcmp(ssid, own_ssid) == 0)
            continue; /* own AP is not an uplink candidate */
        bool dup = false;
        for (int j = 0; j < m; j++) {
            if (ssid[0] && strcmp((char *)s_scan[idx[j]].ssid, ssid) == 0) {
                if (s_scan[i].rssi > s_scan[idx[j]].rssi) idx[j] = i;
                dup = true;
                break;
            }
        }
        if (!dup) idx[m++] = i;
    }
    for (int i = 0; i < m; i++)
        for (int j = i + 1; j < m; j++)
            if (s_scan[idx[j]].rssi > s_scan[idx[i]].rssi) {
                int t = idx[i]; idx[i] = idx[j]; idx[j] = t;
            }
    char err[96];
    esc(err, sizeof(err), s_scan_error);
    size_t o = 0;
    o += (size_t)snprintf(buf + o, cap - o,
        "{\"age_s\":%u,\"scanning\":%s,\"state\":\"%s\",\"generation\":%u,"
        "\"error\":\"%s\",\"aps\":[",
        s_scan_done_ms ? (unsigned)((now_ms() - s_scan_done_ms) / 1000) : 9999,
        s_scan_running ? "true" : "false", s_scan_state,
        (unsigned)s_scan_generation, err);
    bool first = true;
    for (int k = 0; k < m; k++) {
        int i = idx[k];
        bool hidden = s_scan[i].ssid[0] == 0;
        char ssid[128];
        esc(ssid, sizeof(ssid), hidden ? "(hidden)" : (char *)s_scan[i].ssid);
        bool saved = false;
        if (!hidden)
            for (int j = 0; j < MAX_UPLINKS; j++)
                if (strcmp(g_cfg.uplinks[j].ssid, (char *)s_scan[i].ssid) == 0)
                    saved = true;
        int n = snprintf(buf + o, cap - o,
            "%s{\"ssid\":\"%s\",\"hidden\":%s,\"rssi\":%d,\"channel\":%d,"
            "\"auth\":%d,\"saved\":%s}",
            first ? "" : ",", ssid, hidden ? "true" : "false",
            s_scan[i].rssi, s_scan[i].primary, (int)s_scan[i].authmode,
            saved ? "true" : "false");
        if (n < 0 || o + (size_t)n + 3 >= cap) break;
        o += (size_t)n;
        first = false;
    }
    o += (size_t)snprintf(buf + o, cap - o, "]}");
    return (int)o;
}

int wifi_mgr_clients_json(char *buf, size_t cap)
{
    wifi_sta_list_t list = {0};
    esp_wifi_ap_get_sta_list(&list);
    size_t o = 0;
    o += (size_t)snprintf(buf + o, cap - o, "[");
    for (int i = 0; i < list.num; i++) {
        char ip[16] = "", host[64] = "";
        char host_raw[32] = "";
        portENTER_CRITICAL(&s_client_mux);
        for (int j = 0; j < MAX_CLIENTS_CAP * 2; j++) {
            if (memcmp(s_clients[j].mac, list.sta[i].mac, 6) == 0) {
                strlcpy(ip, s_clients[j].ip, sizeof(ip));
                strlcpy(host_raw, s_clients[j].host, sizeof(host_raw));
            }
        }
        portEXIT_CRITICAL(&s_client_mux);
        esc(host, sizeof(host), host_raw);
        int n = snprintf(buf + o, cap - o,
            "%s{\"mac\":\"%02x:%02x:%02x:%02x:%02x:%02x\",\"ip\":\"%s\",\"host\":\"%s\",\"rssi\":%d}",
            i ? "," : "",
            list.sta[i].mac[0], list.sta[i].mac[1], list.sta[i].mac[2],
            list.sta[i].mac[3], list.sta[i].mac[4], list.sta[i].mac[5],
            ip, host, list.sta[i].rssi);
        if (n < 0 || o + (size_t)n + 2 >= cap) break;
        o += (size_t)n;
    }
    o += (size_t)snprintf(buf + o, cap - o, "]");
    return (int)o;
}

void wifi_mgr_get_status(wifi_status_t *out) { *out = s_st; }

/* ---------- manager task ---------- */
static int current_parts(logic_score_parts_t *parts)
{
    int cur = s_st.current_uplink;
    if (parts) memset(parts, 0, sizeof(*parts));
    if (!s_sta_connected_evt || cur < 0 || cur >= MAX_UPLINKS) return 0;
    uplink_hist_t h;
    effective_hist(cur, &h);
    /* Before the first probe lands, live RTT is the only latency
       evidence; fold it in without touching the stored EWMA. */
    if (h.net_rtt_ewma_ms < 0 && s_st.latency_net_ms >= 0)
        h.net_rtt_ewma_ms = s_st.latency_net_ms;
    if (h.gw_rtt_ewma_ms < 0 && s_st.latency_gw_ms >= 0)
        h.gw_rtt_ewma_ms = s_st.latency_gw_ms;
    logic_score_input_t in = {
        .rssi = s_st.rssi, .channel = s_st.channel,
        .current_channel = s_st.channel,
        .neighbours = neighbours_equiv(s_st.channel, s_st.current_ssid),
        .internet_ok = s_st.internet_ok ? 1 : 0,
        .priority = g_cfg.uplinks[cur].priority,
        .metered = g_cfg.uplinks[cur].metered, .hist = &h,
    };
    return logic_score_ex(&in, parts);
}

static bool lease_epoch_stale(void);
static void update_status_fields(void)
{
    wifi_sta_list_t list = {0};
    if (esp_wifi_ap_get_sta_list(&list) == ESP_OK) {
        s_st.ap_clients = list.num;
        if (list.num > 0) s_last_client_seen_ms = now_ms();
        int weakest = 0;
        for (int i = 0; i < list.num; i++)
            if (weakest == 0 || list.sta[i].rssi < weakest)
                weakest = list.sta[i].rssi;
        s_st.ap_client_rssi = weakest; /* 0 = no clients */
    }
    wifi_ap_record_t ap;
    bool have_ap = s_sta_connected_evt &&
                   esp_wifi_sta_get_ap_info(&ap) == ESP_OK;
    if (have_ap) {
        s_st.rssi = ap.rssi;
        s_st.channel = ap.primary;
        memcpy(s_current_bssid, ap.bssid, 6);
        s_st.secondary_channel =
            logic_secondary_channel(ap.primary, (int)ap.second);
        strlcpy(s_st.phy, ap.phy_11n ? "802.11n" :
                          ap.phy_11g ? "802.11g" :
                          ap.phy_11b ? "802.11b" : "unknown",
                sizeof(s_st.phy));
    } else {
        s_st.secondary_channel = 0;
        strlcpy(s_st.phy, "none", sizeof(s_st.phy));
    }
    /* Actual negotiated bandwidth + actual TX (not requested values) */
    /* v1.6.1 HT20 permanent both legs: report 20, no secondary. */
    s_st.bandwidth_mhz = 20;
    s_st.secondary_channel = 0;
    int8_t txq;
    if (s_wifi_started && esp_wifi_get_max_tx_power(&txq) == ESP_OK)
        s_st.tx_power_qdbm = txq;
    s_st.sta_connected = s_sta_connected_evt;
    s_st.sta_has_ip = s_sta_got_ip_evt;
    s_st.nat_ok = s_nat_ok;
    s_st.dhcp_offer_ok = s_dhcp_offer_applied;
    s_st.last_lease_age_s = s_last_lease_ms
        ? (int)((now_ms() - s_last_lease_ms) / 1000) : -1;
    ap_ip_str(s_st.ap_ip, sizeof(s_st.ap_ip));
    if (!s_st.sta_connected || !s_st.sta_has_ip) {
        s_st.internet_ok = false;
        s_st.captive_suspected = false;
        if (!s_st.sta_connected) s_st.dns_ok = false;
    }
    /* Passive traffic proof. lwIP ip.fw = NAT-forwarded PACKETS
       (u16, wrap-safe delta): phone traffic, board probes do not
       increment it. v1.6.1: link_pps removed (mixed board/AP legs,
       fake proof); throughput is a labelled estimate only. */
    uint32_t now = now_ms();
    {
        uint16_t fw = (uint16_t)lwip_stats.ip.fw;
        if (s_counter_prev_ms && now > s_counter_prev_ms) {
            uint32_t dt = now - s_counter_prev_ms;
            uint32_t fw_d = logic_counter_delta_u16(fw, s_fw_prev);
            s_fw_pps = fw_d * 1000 / dt;
            if (fw_d) {
                s_last_fw_ms = now;
                s_stall_latched = false; /* forwarded proof clears */
            }
            /* Sustained peak: fw>=20 continuously for >=1 s.
               One 200 ms spike never arms the stall detector. */
            if (s_fw_pps >= 20) {
                if (!s_fw_sustain_start_ms) {
                    s_fw_sustain_start_ms = now;
                    s_fw_sustain_peak = (int)s_fw_pps;
                } else if ((int)s_fw_pps > s_fw_sustain_peak) {
                    s_fw_sustain_peak = (int)s_fw_pps;
                }
                if (now - s_fw_sustain_start_ms >= 1000) {
                    s_fw_peak_pps = s_fw_sustain_peak;
                    s_fw_peak_ms = now;
                }
            } else {
                s_fw_sustain_start_ms = 0;
                s_fw_sustain_peak = 0;
                if (s_fw_peak_ms && now - s_fw_peak_ms > 30000)
                    s_fw_peak_pps = 0; /* v1.6.2 peak expiry unconditional */
            }
        }
        s_fw_prev = fw;
        s_counter_prev_ms = now;
        struct stats_ip_napt napt = {0};
        ip_napt_get_stats(&napt);
        s_st.nat_active = napt.nr_active_tcp + napt.nr_active_udp +
                          napt.nr_active_icmp;
        s_st.fw_pps = s_fw_pps;
        /* Estimate only (~500 B avg pkt): throughput_est, never proof. */
        s_st.throughput_kbps = s_fw_pps * 4;
        s_st.busy_traffic = s_st.ap_clients > 0 && s_fw_pps >= 8;
        if (s_fw_pps >= 120) {
            if (!s_sat_since_ms) s_sat_since_ms = now;
        } else s_sat_since_ms = 0;
        /* v1.6.2 heap-min context: what was running at the dip */
        {
            uint32_t hm = esp_get_minimum_free_heap_size();
            if (!s_st.heap_min_free || hm < s_st.heap_min_free) {
                s_st.heap_min_free = hm;
                s_st.heap_min_uptime_s = now / 1000;
                s_st.heap_min_fw_pps = s_fw_pps;
                s_st.heap_min_nat = s_st.nat_active;
                s_st.heap_min_clients = s_st.ap_clients;
            }
        }
        if (s_st.ap_clients == 0) {
            if (!s_no_client_since_ms) s_no_client_since_ms = now;
            s_stall_latched = false;
        } else s_no_client_since_ms = 0;
    }
    /* Truthful health + client_path_ok (v1.6.1): structural flags
       alone are NOT phone proof. Require nat_active>0 or recent
       forwarded proof, plus a fresh lease, plus clients present. */
    s_st.board_net_ok = s_st.sta_has_ip && s_probe_fail_streak == 0 &&
                        s_st.latency_net_ms >= 0;
    {
        bool fw_recent = s_last_fw_ms && now - s_last_fw_ms < 10000;
        bool lease_fresh = s_last_lease_ms &&
            now - s_last_lease_ms < 7200000u && !lease_epoch_stale();
        s_st.client_path_ok = logic_client_path_ok(
            s_st.ap_up, s_dhcp_offer_applied, s_nat_ok,
            s_dns_offered[0] && !dns_is_ap_ip(s_dns_offered),
            s_st.dns_ok, logic_fault_is_dead(s_fault),
            s_st.ap_clients, s_st.nat_active, fw_recent, lease_fresh);
    }
    strlcpy(s_st.fault_class, logic_fault_name(s_fault),
            sizeof(s_st.fault_class));
    s_st.ladder_stage = s_ladder_stage;
    if (!g_cfg.configured) strlcpy(s_st.health, "setup", sizeof(s_st.health));
    else if (g_safe_mode) strlcpy(s_st.health, "safe_mode", sizeof(s_st.health));
    else if (!s_st.sta_connected) strlcpy(s_st.health, "searching", sizeof(s_st.health));
    else if (!s_st.sta_has_ip) strlcpy(s_st.health, "no_ip", sizeof(s_st.health));
    else if (s_st.captive_suspected) strlcpy(s_st.health, "captive_login_needed", sizeof(s_st.health));
    else if (s_fault == LOGIC_FAULT_DNS_DEAD) strlcpy(s_st.health, "dns_failing", sizeof(s_st.health));
    else if (s_fault == LOGIC_FAULT_CLIENT_PATH_DEAD) strlcpy(s_st.health, "client_dead", sizeof(s_st.health));
    else if (!s_st.internet_ok) strlcpy(s_st.health, "no_internet", sizeof(s_st.health));
    else if (logic_dns_failing(s_dns_fail_streak)) strlcpy(s_st.health, "dns_failing", sizeof(s_st.health));
    else strlcpy(s_st.health, "online", sizeof(s_st.health));
    /* v1.3.0 derived status: composite score + explain fields */
    {
        logic_score_parts_t parts;
        int raw_score = current_parts(&parts);
        s_score_smooth = s_st.sta_connected
            ? logic_smooth_score(s_score_smooth, raw_score) : -1;
        s_st.score = logic_fault_score_cap(
            s_score_smooth >= 0 ? s_score_smooth : raw_score, s_fault);
        s_st.score_signal = parts.signal;
        s_st.score_channel = parts.channel;
        s_st.score_latency = parts.latency;
        s_st.score_throughput = parts.throughput;
        s_st.score_reliability = parts.reliability;
        s_st.score_internet = parts.internet;
        uplink_hist_t cur_h;
        logic_hist_init(&cur_h, 0, 0);
        if (s_st.current_uplink >= 0 && s_st.current_uplink < MAX_UPLINKS)
            effective_hist(s_st.current_uplink, &cur_h);
        s_st.hist_throughput_kbps = cur_h.throughput_kbps_ewma;
        s_st.hist_latency_ms = cur_h.net_rtt_ewma_ms;
        s_st.hist_success_pct = cur_h.success_pct_ewma;
        s_st.hist_disconnects = cur_h.disconnects;
        {
            /* v1.6.2: degraded names its actual trigger(s); HT20
               has no penalty and is never the reason. Saturation
               proof = sustained fw>=120 + RTT risen under load. */
            int sat_s = s_sat_since_ms
                ? (int)((now - s_sat_since_ms) / 1000) : 0;
            int baseline = cur_h.gw_rtt_ewma_ms >= 0
                ? (int)cur_h.gw_rtt_ewma_ms + 15 : -1;
            bool sat = cur_h.tp_saturated ||
                logic_saturation_proof((int)s_fw_pps, sat_s,
                    cur_h.net_rtt_ewma_ms, baseline);
            logic_degraded_input_t din = {
                .score = s_st.score, .rssi = s_st.rssi,
                .net_rtt_ewma_ms = cur_h.net_rtt_ewma_ms,
                .throughput_kbps_ewma = cur_h.throughput_kbps_ewma,
                .success_pct = cur_h.success_pct_ewma,
                .samples = cur_h.samples, .tp_saturated = sat,
            };
            uint32_t deg = logic_degraded_eval(&din);
            s_st.degraded = s_st.sta_connected && s_st.sta_has_ip &&
                            deg != 0;
            s_st.degraded_reason[0] = 0;
            struct { uint32_t bit; const char *name; } dn[] = {
                { LOGIC_DEG_RSSI, "rssi" }, { LOGIC_DEG_RTT, "rtt" },
                { LOGIC_DEG_SCORE, "score" },
                { LOGIC_DEG_TP_SAT, "throughput_saturated" },
                { LOGIC_DEG_SUCCESS, "success" },
            };
            for (unsigned i = 0; i < sizeof(dn) / sizeof(dn[0]); i++) {
                if (!(deg & dn[i].bit)) continue;
                size_t o = strlen(s_st.degraded_reason);
                snprintf(s_st.degraded_reason + o,
                         sizeof(s_st.degraded_reason) - o, "%s%s",
                         o ? "+" : "", dn[i].name);
            }
        }
        if (s_st.degraded) {
            if (!s_degraded_since_ms) s_degraded_since_ms = now_ms();
        } else s_degraded_since_ms = 0;
        /* Per-uplink history + best other candidate (portal explain) */
        s_st.best_candidate = -1;
        s_st.best_candidate_ssid[0] = 0;
        s_st.best_candidate_score = 0;
        s_st.best_candidate_rssi = 0;
        for (int i = 0; i < MAX_UPLINKS; i++) {
            effective_hist(i, &s_st.uplink_hist[i]);
            s_st.uplink_score[i] = -1;
            if (!g_cfg.uplinks[i].ssid[0] || !g_cfg.uplinks[i].enabled)
                continue;
            if (i == s_st.current_uplink && s_st.sta_connected) {
                s_st.uplink_score[i] = s_st.score;
                continue;
            }
            bool vis; int cand_rssi = 0;
            int sc = candidate_score(i, &vis, &cand_rssi, NULL);
            if (!vis) continue;
            s_st.uplink_score[i] = sc;
            if (sc > s_st.best_candidate_score) {
                s_st.best_candidate = i;
                s_st.best_candidate_score = sc;
                s_st.best_candidate_rssi = cand_rssi;
                strlcpy(s_st.best_candidate_ssid, g_cfg.uplinks[i].ssid,
                        sizeof(s_st.best_candidate_ssid));
            }
        }
        if (s_st.sta_connected)
            snprintf(s_st.score_explain, sizeof(s_st.score_explain),
                     "speed %d/28 (%s) latency %d/24 (%s) reliability "
                     "%d/15 signal %d/10 (%d dBm) channel %d/8 internet "
                     "%d/10%s",
                     parts.throughput,
                     cur_h.throughput_kbps_ewma
                         ? "measured" : "not measured yet",
                     parts.latency,
                     cur_h.net_rtt_ewma_ms >= 0 ? "measured" : "unknown",
                     parts.reliability, parts.signal, s_st.rssi,
                     parts.channel, parts.internet,
                     s_st.best_candidate >= 0 &&
                         s_st.best_candidate_score > s_st.score
                         ? "; a better saved WiFi is visible" : "");
        else
            strlcpy(s_st.score_explain, "no uplink connected",
                    sizeof(s_st.score_explain));
    }
    strlcpy(s_st.channel_advice, s_channel_advice,
            sizeof(s_st.channel_advice));
    {
        /* v1.6.0: no periodic auto scan while clients use a live
           uplink. next_scan_s only counts to the no-client idle
           scan; with clients it is -1 (none scheduled). */
        uint32_t now2 = now_ms();
        if (s_scan_running) s_st.next_scan_s = 0;
        else if (!logic_auto_scan_allowed(s_st.ap_clients,
                     client_seen_age_s(), false))
            s_st.next_scan_s = -1; /* clients/recent: none scheduled */
        else if (s_next_idle_scan_ms &&
                 !time_reached(now2, s_next_idle_scan_ms))
            s_st.next_scan_s = (int)((int32_t)(s_next_idle_scan_ms - now2) / 1000);
        else s_st.next_scan_s = 0;
    }
    if (!g_cfg.configured)
        strlcpy(s_st.why_reason, "setup: add your router WiFi to start",
                sizeof(s_st.why_reason));
    else if (!s_st.sta_connected)
        snprintf(s_st.why_reason, sizeof(s_st.why_reason),
                 "searching (%.40s)%s", s_st.last_switch_reason[0]
                     ? s_st.last_switch_reason : "no uplink yet",
                 low_latency() ? "; low-lat" : "");
    else {
        char speed_s[28];
        if (s_st.hist_throughput_kbps)
            snprintf(speed_s, sizeof(speed_s), "%u kbps seen",
                     (unsigned)s_st.hist_throughput_kbps);
        else
            strlcpy(speed_s, "not measured yet", sizeof(speed_s));
        snprintf(s_st.why_reason, sizeof(s_st.why_reason),
                 "%.20s on %.20s: score %d (speed %.20s, "
                 "latency %d ms live, success %d%%) RSSI %d HT%d TX %.1fdBm"
                 "%s%s%s%.9s",
                 s_st.last_switch_reason[0] ? s_st.last_switch_reason : "auto",
                 s_st.current_ssid, s_st.score,
                 speed_s,
                 s_st.latency_net_ms >= 0 ? s_st.latency_net_ms
                                          : s_st.hist_latency_ms, s_st.hist_success_pct, s_st.rssi,
                 s_st.bandwidth_mhz, s_st.tx_power_qdbm / 4.0,
                 s_st.degraded ? " DEGRADED(" : "",
                 s_st.degraded ? s_st.degraded_reason : "",
                 s_st.degraded ? ")" : "",
                 low_latency() ? "; low-lat" : "");
    }
}

static void handle_got_ip(void)
{
    esp_netif_ip_info_t ip;
    if (esp_netif_get_ip_info(s_sta_netif, &ip) == ESP_OK) {
        ip_str(ip.ip.addr, s_st.sta_ip, sizeof(s_st.sta_ip));
        ip_str(ip.gw.addr, s_st.gateway, sizeof(s_st.gateway));
        uint32_t sta_host = ntohl(ip.ip.addr);
        uint32_t mask_host = ntohl(ip.netmask.addr);
        int want = logic_pick_subnet_octet(g_cfg.ap_subnet_octet, sta_host, mask_host);
        if (want != g_cfg.ap_subnet_octet) {
            char old_ip[16], detail[112];
            ap_ip_str(old_ip, sizeof(old_ip));
            app_config_t *cand = config_candidate_begin();
            cand->ap_subnet_octet = (uint8_t)want;
            config_candidate_commit();
            ap_ip_apply();
            snprintf(detail, sizeof(detail),
                     "AP subnet conflict: portal moved %s -> %s, clients must rejoin",
                     old_ip, s_st.ap_ip);
            faultlog_add("subnet_conflict", detail);
            deauth_all_clients(); /* force fresh DHCP on new subnet */
        }
        uint32_t gw_host = ntohl(ip.gw.addr);
        int uplink_idx = s_connecting >= 0 ? s_connecting
                                           : s_st.current_uplink;
        /* v1.6.1 epoch on every got-IP; NAT flush + client refresh
           ONLY when STA IP actually changed on a switch (stale NAT
           mappings hang apps). Same IP: sessions kept, no deauth. */
        bool ip_changed = s_last_sta_ip_host &&
                          s_last_sta_ip_host != sta_host;
        bool uplink_changed = s_last_nat_uplink != -2 &&
                              s_last_nat_uplink != uplink_idx;
        epoch_bump(ip_changed ? "got_ip_ip_change" :
                   uplink_changed ? "got_ip_uplink_change" : "got_ip");
        s_stall_latched = false; s_fw_peak_pps = 0;
        s_ok_pass_streak = 0;
        s_dead_episode_counted = false;
        if (ip_changed || uplink_changed) {
            s_dns_override[0] = 0; s_dns_override_src[0] = 0;
        }
        if (ip_changed) {
            /* v1.6.4: NAT table KEPT across switch. lwIP rewrites
               source to the STA netif's current IP at packet time;
               flushing broke TCP/QUIC sessions for seconds. No
               portmaps exist (compiled out), nothing to re-apply. */
            char d[96];
            snprintf(d, sizeof(d),
                     "STA IP changed on switch: NAT kept, clients kept clients=%d",
                     s_st.ap_clients);
            faultlog_add("nat", d);
            s_ip_change_refresh = s_st.ap_clients > 0;
        }
        if (!s_nat_ok) {
            s_nat_ok = esp_netif_napt_enable(s_ap_netif) == ESP_OK;
            if (!s_nat_ok) faultlog_add("nat", "NAT enable FAILED at got IP");
        }
        esp_netif_set_default_netif(s_sta_netif); /* default route = uplink */
        /* Gratuitous ARP: router learns our STA IP/MAC instantly,
           gateway ARP overlaps validation probe. */
        {
            struct netif *impl = esp_netif_get_netif_impl(s_sta_netif);
            if (impl) etharp_gratuitous(impl);
        }
        s_got_ip_ms = now_ms();
        if (s_assoc_ms && s_got_ip_ms >= s_assoc_ms)
            s_st.dhcp_ms = s_got_ip_ms - s_assoc_ms;
        if (s_switch_start_ms && s_assoc_ms >= s_switch_start_ms)
            s_st.connect_ms = s_assoc_ms - s_switch_start_ms;
        s_st.channel_changed = s_switch_from_channel > 0 &&
                               s_st.channel != s_switch_from_channel;
        {
            esp_netif_dns_info_t d = {0};
            char dns_s[16] = "(none)";
            if (esp_netif_get_dns_info(s_sta_netif, ESP_NETIF_DNS_MAIN, &d) == ESP_OK)
                ip_str(d.ip.u_addr.ip4.addr, dns_s, sizeof(dns_s));
            ESP_LOGI(TAG, "STA online ip=%s gw=%s dns=%s ap=%s NAT=%s channel=%d",
                     s_st.sta_ip, s_st.gateway, dns_s, s_st.ap_ip,
                     s_nat_ok ? "on" : "OFF", s_st.channel);
        }
        s_last_sta_ip_host = sta_host;
        s_last_gateway_host = gw_host;
        s_last_nat_uplink = uplink_idx;
        s_st.nat_ok = s_nat_ok;
        /* v1.6.4: cache this lease for optimistic reuse. Only a
           real DHCP lease refreshes saved_ms; an optimistic static
           GOT_IP keeps the original age so the age gate works. */
        if (uplink_idx >= 0 && uplink_idx < MAX_UPLINKS) {
            wifi_ap_record_t apinfo;
            lease_cache_t *lc = &s_lease[uplink_idx];
            if (esp_wifi_sta_get_ap_info(&apinfo) == ESP_OK)
                memcpy(lc->bssid, apinfo.bssid, 6);
            lc->ip = ip.ip.addr; lc->mask = ip.netmask.addr;
            lc->gw = ip.gw.addr;
            esp_netif_dns_info_t dd = {0};
            lc->dns = esp_netif_get_dns_info(s_sta_netif,
                        ESP_NETIF_DNS_MAIN, &dd) == ESP_OK
                      ? dd.ip.u_addr.ip4.addr : 0;
            lc->dns2 = esp_netif_get_dns_info(s_sta_netif,
                        ESP_NETIF_DNS_BACKUP, &dd) == ESP_OK
                      ? dd.ip.u_addr.ip4.addr : 0;
            struct netif *impl2 = esp_netif_get_netif_impl(s_sta_netif);
            struct eth_addr *eth_ret = NULL;
            const ip4_addr_t *ip_ret = NULL;
            ip4_addr_t gw4 = { .addr = ip.gw.addr };
            if (impl2 && etharp_find_addr(impl2, &gw4, &eth_ret,
                                          &ip_ret) >= 0 && eth_ret) {
                memcpy(lc->gw_mac, eth_ret->addr, 6);
                lc->gw_mac_valid = true;
            }
            if (s_optimistic_idx != uplink_idx || !lc->valid)
                lc->saved_ms = now_ms();
            lc->valid = true;
            if (s_optimistic_idx == uplink_idx &&
                !s_optimistic_validate_until_ms) {
                s_optimistic_validate_until_ms = now_ms() + 800;
                struct netif *impl3 =
                    esp_netif_get_netif_impl(s_sta_netif);
                ip4_addr_t gwq = { .addr = ip.gw.addr };
                if (impl3) etharp_request(impl3, &gwq);
            }
        }
    }
    {
        uint32_t deauth_before = s_fw_deauth_ms;
        dhcp_dns_update(false);
        if (s_ip_change_refresh) {
            s_ip_change_refresh = false;
            /* v1.6.3 invisibility: NO unconditional deauth on
               switch. AP subnet/gateway unchanged, lease stays
               valid, CSA moves clients with the channel, NAT
               NAT table kept (v1.6.4). dhcp_dns_update
               above deauths ONLY if old DNS proven dead. Deauth
               here only if user explicitly enabled refresh. */
            if (g_cfg.refresh_clients_on_switch &&
                s_fw_deauth_ms == deauth_before &&
                s_st.ap_clients > 0) {
                s_st.deauth_done = true;
                deauth_all_clients(); /* user-opted fresh lease */
            } else if (s_st.ap_clients > 0 &&
                       s_fw_deauth_ms == deauth_before) {
                faultlog_add("switch",
                    "clients kept on switch (CSA, no deauth)");
            }
        }
    }
    s_probe_due = true; /* event-driven validation bundle */
    apply_tx_power(); /* AUTO country can change on connect: re-max TX */
    if (s_connecting >= 0) {
        on_uplink_success(s_connecting);
        s_connecting = -1;
    }
    update_channel_advice();
    s_connected_no_ip_since_ms = 0;
    s_disconnected_since_ms = 0;
}

/* v1.6.0 client-path proof + recovery ladder.
   Board TCP ok is NOT phone proof. Evidence: DNS probe result,
   gateway, lease epoch, NAT-forwarded packets, churn (excluding
   firmware deauth). Windowless: fault at any age counts. Repair
   must re-earn proof; fresh lease alone never clears DNS/stall.
   Ladder: 1 DNS refresh -> 2 NAT/DHCP/lease -> 3 DHCP renew ->
   4 reconnect same -> 5 switch best other (same-channel bonus,
   cache-only) -> 6 AP repair -> 7 backoff. Pinned skips 5 only. */
static bool lease_epoch_stale(void)
{
    if (s_st.ap_clients <= 0 || !s_epoch_ms) return false;
    if (now_ms() - s_epoch_ms < 60000) return false; /* rejoin window */
    if (s_fw_pps >= 8 || s_st.nat_active > 0) return false; /* proven */
    return !s_last_lease_ms || s_last_lease_ms < s_epoch_ms;
}
static bool stall_bad_now(void)
{
    /* v1.6.2 advisory evidence with 15 s TTL. Soft evidence only:
       logic_client_path_decision vetoes it while board net+DNS
       are healthy, so it can never repair/switch on its own. */
    if (s_stall_latched &&
        now_ms() - s_stall_latched_ms > 15000) {
        s_stall_latched = false;
        s_fw_peak_pps = 0;
    }
    return s_stall_latched && s_st.ap_clients > 0 &&
           s_st.sta_has_ip && s_fw_pps == 0;
}
static bool client_path_check(uint32_t now);
static void ladder_log(int stage, const char *what)
{
    char d[96];
    snprintf(d, sizeof(d), "ladder%d %s fault=%s clients=%d fw=%upps",
             stage, what, logic_fault_name(s_fault), s_st.ap_clients,
             (unsigned)s_fw_pps);
    faultlog_add("recovery", d);
    ESP_LOGW(TAG, "%s", d);
}
static void recovery_ladder(uint32_t now)
{
    if (s_connecting >= 0 || !g_cfg.configured || g_safe_mode) return;
    if (s_ok_pass_streak > 0 && s_confirm_at_ms)
        return; /* one recovery pass seen: await confirm-clear */
    if (!logic_fault_is_dead(s_fault) &&
        s_fault != LOGIC_FAULT_CAPTIVE) {
        s_ladder_stage = 0;
        s_ladder_done_mask = 0;
        s_ladder_signature = -1;
        return;
    }
    /* v1.6.2 ladder defense: CLIENT_PATH_DEAD with healthy board
       net+DNS and no corroboration is a false fault (soft stall/
       lease evidence). Reset ladder, clear latch+peak, never
       lease-repair or switch on it. */
    if (s_fault == LOGIC_FAULT_CLIENT_PATH_DEAD &&
        s_last_net_ok && s_last_dns_ok &&
        !client_path_check(now)) {
        faultlog_add("recovery",
            "client_path_dead uncorroborated+healthy: ladder reset, no repair");
        s_fault = LOGIC_FAULT_HEALTHY;
        s_fault_since_ms = 0;
        s_ladder_stage = 0;
        s_ladder_done_mask = 0;
        s_ladder_signature = -1;
        s_stall_latched = false;
        s_fw_peak_pps = 0;
        return;
    }
    if (s_ladder_signature != (int)s_fault) {
        s_ladder_signature = (int)s_fault;
        s_ladder_done_mask = 0;
        s_ladder_episode_start_ms = now;
        s_ladder_next_ms = now; /* act immediately on proven fault */
        if (s_fault_since_ms)
            s_st.detect_ms = now - s_fault_since_ms;
    }
    if (!time_reached(now, s_ladder_next_ms)) return;
    int pinned = g_cfg.pin_index >= 0 ? g_cfg.pin_index : s_temp_pin;
    int cur = s_st.current_uplink;
    int escape = (pinned < 0 && cur >= 0)
        ? pick_escape_candidate_ex(cur,
              logic_fault_fast_escape(s_fault)) : -1;
    int stage = logic_ladder_next(s_fault, s_ladder_done_mask,
                                  pinned >= 0, escape >= 0);
    s_ladder_stage = stage;
    /* Per-stage gentle caps: same stage at most 3/hour.
       v1.6.2 cap-hit = backoff stage 7, NEVER skip toward a more
       disruptive stage/switch (inverted cap bypassed stage 1
       straight to switch). Fast-escape faults exempt. */
    if (stage >= 1 && stage <= 6 && s_last_repair_ms[stage] &&
        now - s_last_repair_ms[stage] < 1200000 &&
        s_ladder_done_mask &&
        logic_ladder_cap_blocks(s_fault)) {
        s_ladder_stage = 7;
        ladder_log(7, "cap_backoff_no_skip");
        s_ladder_done_mask = 0;
        s_ladder_next_ms = now + jitter_ms(30000);
        s_probe_due = true;
        return;
    }
    s_last_repair_ms[stage] = now;
    s_ladder_done_mask |= (1u << stage);
    /* Verify window after each stage: probe bundle decides. */
    s_ladder_next_ms = now + 1500;
    switch (stage) {
    case 1: { /* DNS: actually CHANGE resolver, never re-offer dead */
        ladder_log(1, "dns_change_resolver");
        /* Candidates in order: backup, gateway, last working.
           First that answers AND differs from the offered dead
           resolver is adopted as DHCP offer + clients refreshed.
           Re-offering the same dead resolver is not a repair. */
        const char *cands[3] = { s_st.dns2, s_st.gateway, s_dns_working };
        bool changed = false;
        for (int i = 0; i < 3 && !changed; i++) {
            const char *c = cands[i];
            if (!c[0] || strcmp(c, s_dns_offered) == 0 ||
                dns_is_ap_ip(c))
                continue;
            bool dup = false;
            for (int j = 0; j < i; j++)
                if (strcmp(cands[j], c) == 0) dup = true;
            if (dup) continue;
            if (dns_probe_once(c)) {
                adopt_dns_offer(c, "ladder1_alt_dns");
                changed = true;
            }
        }
        if (!changed) {
            /* No alt answers: keep last offer (never AP-IP poison),
               log honestly, next ladder stage decides. */
            faultlog_add("dns", "ladder1: no alt resolver answers, offer kept");
            dhcp_dns_update(false);
        }
        s_probe_due = true;
        break;
    }
    case 2: /* NAT + DHCP/DNS offer + fresh lease if epoch stale */
        ladder_log(2, "nat_dhcp_lease_repair");
        nat_reset("ladder repair");
        dhcp_dns_update(true);
        if (s_st.ap_clients > 0 && lease_epoch_stale()) {
            s_st.deauth_done = true;
            deauth_all_clients();
        }
        s_probe_due = true;
        break;
    case 3: /* upstream DHCP renew: new IP/gateway/DNS, same assoc */
        ladder_log(3, "dhcp_renew");
        esp_netif_dhcpc_stop(s_sta_netif);
        esp_netif_dhcpc_start(s_sta_netif);
        s_ladder_next_ms = now + 2500;
        break;
    case 4: /* reconnect same BSSID/channel from cache, fast */
        ladder_log(4, "reconnect_same");
        if (cur >= 0) connect_to(cur, "same_uplink_retry");
        s_ladder_next_ms = now + 4000;
        break;
    case 5: /* switch best other, cache-only, same-channel bonus */
        ladder_log(5, "switch_best_other");
        if (!s_escape_episode_start_ms)
            s_escape_episode_start_ms = now;
        if (escape >= 0) {
            if (cur >= 0) on_uplink_failure(cur, logic_fault_name(s_fault));
            connect_to(escape, s_fault == LOGIC_FAULT_DNS_DEAD
                       ? "dns_dead_escape" : "client_path_dead");
        }
        s_ladder_next_ms = now + 6000;
        break;
    case 6: /* AP repair only: config/IP/DHCP, no uplink move */
        ladder_log(6, "ap_repair");
        s_ap_last_recovery_ms = 0; /* allow ap_health to act now */
        ap_health_check();
        dhcp_dns_update(true);
        if (!s_nat_ok)
            s_nat_ok = esp_netif_napt_enable(s_ap_netif) == ESP_OK;
        s_probe_due = true;
        break;
    default: /* 7 backoff, then re-enter ladder while fault lasts */
        ladder_log(7, "backoff_retry");
        s_ladder_done_mask = 0;
        s_ladder_next_ms = now + jitter_ms(30000);
        s_probe_due = true;
        break;
    }
}
static bool client_path_check(uint32_t now)
{
    /* Tick-level evidence, pure decision. Returns true when phone
       path is proven bad even if board TCP passes. */
    int drops = 0;
    for (int i = 0; i < 8; i++)
        if (s_client_drop_ms[i] && now - s_client_drop_ms[i] < 300000 &&
            !(s_fw_deauth_ms &&
              s_client_drop_ms[i] >= s_fw_deauth_ms &&
              s_client_drop_ms[i] - s_fw_deauth_ms < 5000))
            drops++; /* firmware deauth drops do not count as churn */
    int pinned = g_cfg.pin_index >= 0 ? g_cfg.pin_index : s_temp_pin;
    int cur = s_st.current_uplink;
    logic_client_path_input_t in = {
        .ap_up = s_st.ap_up,
        .dhcp_offer_ok = s_dhcp_offer_applied,
        .nat_ok = s_nat_ok,
        .dns_offer_ok = s_dns_offered[0] != 0,
        .board_internet_ok = s_last_net_ok,
        .board_dns_ok = s_last_dns_ok,
        .probe_fail_streak = s_probe_fail_streak,
        .dns_fail_streak = s_dns_fail_streak,
        .gw_dns_fail_streak = s_gw_dns_fail_streak,
        .lease_stale = lease_epoch_stale(),
        .post_switch_window = true, /* windowless v1.6.0 */
        .pinned = pinned >= 0,
        .prev_available = s_previous >= 0 && s_previous != cur,
        .dns_failing = logic_dns_failing(s_dns_fail_streak),
        .gw_dns_dead = s_gw_dns_fail_streak >= 2,
        .lease_epoch_stale = lease_epoch_stale(),
        .stall_bad = stall_bad_now(),
        .other_available = cur >= 0 && pick_escape_candidate(cur) >= 0,
        .clients = s_st.ap_clients,
        .client_drops_5min = drops,
        .repair_stage = s_ladder_stage ? 1 : 0,
        .since_repair_s = 99,
    };
    return logic_client_path_decision(&in) != LOGIC_CP_OK;
}

/* v1.5.0 switch budget: opportunistic moves only (better/roam/
   explore). Emergency, failover, pin and user use-now are exempt. */
static bool budget_ok(void)
{
    uint32_t now = now_ms(); int n = 0;
    for (int i = 0; i < 8; i++)
        if (s_budget_ms[i] && now - s_budget_ms[i] < 3600000u) n++;
    bool degraded_sustained = s_degraded_since_ms &&
        now - s_degraded_since_ms > 180000;
    return logic_switch_budget_ok(n, degraded_sustained);
}
static void budget_spend(void)
{
    s_budget_ms[s_budget_head] = now_ms();
    s_budget_head = (s_budget_head + 1) & 7;
}

/* v1.5.4 re-eval decision log: one fault-log line per re-eval
   (fault log is what Copy Log exports). Detail must fit the 56-byte
   fault entry, so reason first, SSIDs truncated: the reason and
   both RSSI/score pairs always survive. */
static const char *trial_reason_str(logic_trial_t t)
{
    switch (t) {
    case LOGIC_TRIAL_OK: return "trial";
    case LOGIC_TRIAL_CUR_GOOD: return "stay-good";
    case LOGIC_TRIAL_NO_6DB: return "stay-no6db";
    case LOGIC_TRIAL_SCORE_FLOOR: return "stay-score";
    case LOGIC_TRIAL_BUSY: return "stay-busy";
    case LOGIC_TRIAL_COOLDOWN: return "stay-cooldown";
    case LOGIC_TRIAL_DWELL: return "stay-dwell";
    case LOGIC_TRIAL_BUDGET: return "stay-budget";
    }
    return "stay";
}
static void reeval_log(const char *verb, int cur, int cur_score,
                       int cand, int cand_score, int cand_rssi)
{
    /* v1.5.5: coalesce identical repeat decisions 30 min so night
       re-evals cannot overwrite fault history. */
    {
        char key[96];
        snprintf(key, sizeof(key), "%s %d %d %d", verb, cur, cand,
                 cand_rssi);
        if (strcmp(key, s_reeval_last_log) == 0 &&
            now_ms() - s_reeval_last_log_ms < 1800000)
            return;
        strlcpy(s_reeval_last_log, key, sizeof(s_reeval_last_log));
        s_reeval_last_log_ms = now_ms();
    }
    char d[64];
    if (cand >= 0)
        snprintf(d, sizeof(d), "%s %.10s %d/%d>%.10s %d/%d", verb,
                 g_cfg.uplinks[cur].ssid, s_st.rssi, cur_score,
                 g_cfg.uplinks[cand].ssid, cand_rssi, cand_score);
    else
        snprintf(d, sizeof(d), "%s %.10s %d/%d no-visible-cand", verb,
                 g_cfg.uplinks[cur].ssid, s_st.rssi, cur_score);
    faultlog_add("reeval", d);
}
/* Arm rollback verdict for a switch to idx (call AFTER connect_to,
   like explore). Per-candidate trial cooldown 30 min from trial
   start (60 min if rolled back/failed) is the anti-flap bound for
   clearly-better trials that break dwell/budget. */
static void trial_begin(int idx, int prev, int prev_score,
                        int prev_rssi, uint32_t now)
{
    s_trial_idx = idx;
    s_trial_prev = prev;
    s_trial_prev_score = prev_score;
    s_trial_prev_rssi = prev_rssi;
    s_trial_deadline_ms = now + 90000;
    s_trial_cooldown_until[idx] = now + 1800000;
}
static bool reeval_scan_start(uint32_t now, bool boot)
{
    if (s_scan_running || !start_scan(false)) return false;
    s_last_reeval_scan_ms = now;
    s_reeval_pending = true;
    s_reeval_defer_logged = false;
    char d[64];
    snprintf(d, sizeof(d), "%s scan %.10s %d/%d next%ds",
             boot ? "boot_reeval" : "reeval",
             s_st.current_ssid, s_st.rssi, s_st.score,
             logic_reeval_interval_s(s_st.rssi, low_latency()));
    faultlog_add("reeval", d);
    return true;
}
static void manager_task(void *arg)
{
    (void)arg;
    s_heartbeat++;
    if (g_cfg.configured && !g_safe_mode) {
        /* Boot scan only if there is a real choice (>=2 uplinks, no
           pin): with one uplink, join it directly and don't blast
           probe requests at every neighbour on every reboot. */
        if (enabled_uplink_count() >= 2 && g_cfg.pin_index < 0)
            start_scan(true);
        /* Wait for scan-done (max 4 s), not a blind fixed delay. */
        for (int i = 0; i < 60 && s_scan_running; i++) { /* v1.5.3: 6 s, full scan */
            vTaskDelay(pdMS_TO_TICKS(100));
            s_heartbeat++;
        }
        int idx = -1;
        if (g_cfg.pin_index >= 0 && g_cfg.uplinks[g_cfg.pin_index].ssid[0] &&
            g_cfg.uplinks[g_cfg.pin_index].enabled)
            idx = g_cfg.pin_index;
        else
            idx = pick_best_candidate(-1);
        if (idx >= 0) {
            char d[80];
            snprintf(d, sizeof(d), "boot pick %s (scan %s)",
                     g_cfg.uplinks[idx].ssid,
                     s_scan_done_ms ? "done" : "none/last-rssi");
            faultlog_add("boot_pick", d);
            connect_to(idx, "boot");
        }
    }
    uint32_t last_eval_ms = 0;
    bool was_got_ip = false;
    uint32_t last_emergency_ms = 0;
    uint32_t last_retry_ms = now_ms(); /* deadline, wrap-safe */
    for (;;) {
        vTaskDelay(pdMS_TO_TICKS(200)); /* v1.3.1: smaller switch gap */
        s_heartbeat++;
        uint32_t now = now_ms();
        update_status_fields();
        ap_health_check(); /* AP invariant, also in setup/safe mode */
        if (s_st.sta_has_ip && !s_nat_ok &&
            (!s_nat_retry_ms || now - s_nat_retry_ms > 30000)) {
            s_nat_retry_ms = now;
            s_nat_ok = esp_netif_napt_enable(s_ap_netif) == ESP_OK;
        }
        if (s_wifi_started && !s_dhcp_offer_applied &&
            (!s_dhcp_retry_ms || now - s_dhcp_retry_ms > 60000)) {
            s_dhcp_retry_ms = now;
            dhcp_dns_update(true); /* restarts dhcps to apply offer flags */
        }
        {   /* v1.5.2: re-capture late/changed upstream DNS: every 5 s
               while DNS missing, else every 30 s (cheap netif read,
               no radio traffic, gentle on router). */
            static uint32_t s_dns_recheck_ms;
            uint32_t iv = s_st.dns[0] ? 30000u : 5000u;
            if (s_st.sta_has_ip &&
                (!s_dns_recheck_ms || now - s_dns_recheck_ms > iv)) {
                s_dns_recheck_ms = now;
                dhcp_dns_update(false);
            }
        }
        if (s_blocked_client_evt) {
            s_blocked_client_evt = false;
            faultlog_add("client_blocked", "denylisted device rejected");
        }
        if (s_ap_client_drop_evt)
            s_client_drop_ms[s_client_drop_head++ & 7] = now;
        if (s_sta_drop_evt || s_ap_client_drop_evt) {
            /* v1.5.0 forensics: one coalesced line per drop kind+reason
               per 60 s, with the context that explains it. */
            bool sta_drop = s_sta_drop_evt;
            int reason = sta_drop ? s_last_disconnect_reason
                                  : s_ap_client_drop_reason;
            s_sta_drop_evt = false; s_ap_client_drop_evt = false;
            bool post_sw_drop = !sta_drop && s_switch_start_ms &&
                now >= s_switch_start_ms &&
                now - s_switch_start_ms < 15000;
            if (!post_sw_drop && s_drop_log_ms &&
                now - s_drop_log_ms < 60000 &&
                reason == s_drop_log_reason) {
                s_drop_coalesced++;
            } else {
                char d[160];
                /* v1.6.3 CSA proof: client drop within 10 s of a
                   switch = client did not follow CSA (or our
                   deauth); no such line = invisible move. */
                int post_sw_ms = post_sw_drop
                    ? (int)(now - s_switch_start_ms) : -1;
                snprintf(d, sizeof(d),
                    "%s drop reason=%d rssi=%d ch=%d clients=%d tp=%ukbps "
                    "score=%d brownout=%d coalesced=%d post_switch_ms=%d",
                    sta_drop ? "uplink" : "ap_client", reason,
                    sta_drop ? s_sta_drop_rssi : s_st.ap_client_rssi,
                    s_st.channel, s_st.ap_clients,
                    (unsigned)s_st.throughput_kbps, s_st.score,
                    g_brownout_count, s_drop_coalesced, post_sw_ms);
                faultlog_add("drop", d);
                s_drop_log_ms = now; s_drop_log_reason = reason;
                s_drop_coalesced = 0;
            }
        }

        if (s_st.internet_ok && s_last_switch_ms &&
            now - s_last_switch_ms > 1800000 &&
            s_st.current_uplink >= 0)
            s_attempts[s_st.current_uplink] = 0; /* 30 min stable */
        if (s_temp_pin >= 0 && s_temp_pin_until_ms &&
            time_reached(now, s_temp_pin_until_ms)) {
            s_temp_pin = -1; /* use_now temp pin expired (60 min) */
            s_temp_pin_until_ms = 0;
            faultlog_add("temp_pin", "use_now pin expired, back to auto");
        }
        if (s_scan_running && s_scan_started_ms &&
            now - s_scan_started_ms > 8000) {
            /* 8 s scan watchdog: a wedged scan must not block failover */
            esp_wifi_scan_stop();
            s_scan_running = false;
            s_st.scanning = false;
            strlcpy(s_scan_state, "error", sizeof(s_scan_state));
            strlcpy(s_scan_error, "scan timed out (8s watchdog)",
                    sizeof(s_scan_error));
            faultlog_add("scan_fail", s_scan_error);
        }
        if (s_scan_requested) {
            s_scan_requested = false;
            start_scan_ex(s_scan_full, true); /* user: live recheck */
        }
        if (s_use_now_request >= 0) {
            int idx = s_use_now_request;
            s_use_now_request = -1;
            if (!g_safe_mode && g_cfg.configured) {
                s_temp_pin = idx;
                s_temp_pin_until_ms = now_ms() + 3600000;
                s_cooldown_until[idx] = 0;
                connect_to(idx, "use_now");
            }
        }

        /* v1.6.4 optimistic lease watchdog + validation fallback.
           Connected but no GOT_IP 800 ms after assoc: re-apply
           static (synthesise GOT_IP) or kick dhcpc once. */
        if (s_connecting >= 0 && s_sta_connected_evt &&
            !s_sta_got_ip_evt && s_assoc_ms &&
            now - s_assoc_ms > 800 && !s_dhcpc_kick_done) {
            s_dhcpc_kick_done = true;
            if (s_optimistic_idx == s_connecting) {
                lease_cache_t *lc = &s_lease[s_connecting];
                esp_netif_ip_info_t ip = {0};
                ip.ip.addr = lc->ip; ip.netmask.addr = lc->mask;
                ip.gw.addr = lc->gw;
                esp_netif_set_ip_info(s_sta_netif, &ip);
                s_sta_got_ip_evt = true;
                s_sta_got_ip_pending = true;
                faultlog_add("lease",
                    "cached lease GOT_IP synthesised (watchdog)");
            } else {
                esp_netif_dhcpc_start(s_sta_netif);
                faultlog_add("dhcp", "dhcpc kick after assoc no-IP");
            }
        }
        /* Optimistic validation: gateway ARP reply or probe ok
           within 800 ms of GOT_IP, else fallback DORA. */
        if (s_optimistic_idx >= 0 && !s_optimistic_validated &&
            s_optimistic_validate_until_ms &&
            time_reached(now, s_optimistic_validate_until_ms)) {
            lease_cache_t *lc = &s_lease[s_optimistic_idx];
            struct netif *impl = esp_netif_get_netif_impl(s_sta_netif);
            struct eth_addr *eth_ret = NULL;
            const ip4_addr_t *ip_ret = NULL;
            ip4_addr_t gw4 = { .addr = lc->gw };
            bool arp_ok = impl && etharp_find_addr(
                impl, &gw4, &eth_ret, &ip_ret) >= 0 && eth_ret &&
                (!lc->gw_mac_valid ||
                 memcmp(eth_ret->addr, lc->gw_mac, 6) == 0);
            if (arp_ok || s_last_net_ok) {
                s_optimistic_validated = true;
                s_optimistic_validate_until_ms = 0;
                faultlog_add("lease",
                    "cached lease validated by gateway ARP");
            } else {
                faultlog_add("lease",
                    "cached lease unvalidated: fallback DORA");
                lc->valid = false;
                s_optimistic_idx = -1;
                s_optimistic_validate_until_ms = 0;
                s_sta_got_ip_evt = false;
                esp_netif_dhcpc_start(s_sta_netif);
            }
        }
        /* Optimistic lease renewal: DORA re-acquire at 2 h idle /
           4 h hard (lease/2 unknown, age gate caps at 4 h). */
        if (s_optimistic_idx >= 0 && s_optimistic_validated &&
            s_st.sta_has_ip && s_connecting < 0) {
            lease_cache_t *lc = &s_lease[s_optimistic_idx];
            uint32_t age_s = lc->saved_ms
                ? (now - lc->saved_ms) / 1000 : 0;
            if (logic_lease_renewal_due(age_s, s_st.ap_clients)) {
                faultlog_add("lease", "cached lease renewal DORA");
                s_optimistic_idx = -1;
                s_optimistic_validated = false;
                s_sta_got_ip_evt = false;
                esp_netif_dhcpc_start(s_sta_netif);
            }
        }
        if (s_sta_got_ip_pending) {
            s_sta_got_ip_pending = false;
            if (s_sta_got_ip_evt) handle_got_ip();
        }
        was_got_ip = s_sta_got_ip_evt; (void)was_got_ip;
        {
            static uint32_t seen_scan_done_ms;
            if (s_scan_done_ms && s_scan_done_ms != seen_scan_done_ms) {
                seen_scan_done_ms = s_scan_done_ms;
                update_channel_advice();
                /* v1.6.0: scan-done never touches bandwidth/AP */
                s_eval_due = true; /* act on fresh scan now, not in 30 s */
            }
        }

        if (!s_sta_connected_evt && g_cfg.configured) {
            if (!s_disconnected_since_ms) s_disconnected_since_ms = now;
        } else s_disconnected_since_ms = 0;
        if (s_sta_connected_evt && !s_sta_got_ip_evt) {
            if (!s_connected_no_ip_since_ms) s_connected_no_ip_since_ms = now;
        } else s_connected_no_ip_since_ms = 0;

        /* Early terminal disconnect (auth/handshake): fail fast, do not
           wait out the 20 s timeout. Connected-no-IP >30 s also fails
           over (below, emergency). Connect timeout/DHCP-dead: rollback. */
        if (s_connect_failed_evt && s_connecting >= 0) {
            s_connect_failed_evt = false;
            int failed = s_connecting;
            s_connecting = -1;
            on_uplink_failure(failed, "connect_api_failed");
            int next = pick_escape_candidate_ex(failed, true);
            if (next >= 0) connect_to(next, "failover");
            continue;
        }
        s_connect_failed_evt = false;
        bool early_terminal = s_connecting >= 0 && !s_sta_connected_evt &&
            s_disconnect_evt_ms &&
            s_disconnect_evt_ms >= s_connect_started_ms &&
            logic_terminal_disconnect(s_last_disconnect_reason);
        uint32_t connect_timeout_ms =
            (s_previous >= 0 && s_previous != s_connecting) ? 10000 : 20000;
        bool deadline_hit = s_connect_deadline_ms &&
            time_reached(now, s_connect_deadline_ms) &&
            !s_sta_got_ip_evt &&
            !(s_connect_bssid_pinned && s_sta_connected_evt &&
              now - s_connect_started_ms < 4000);
        if (s_connecting >= 0 &&
            (early_terminal || deadline_hit ||
             now - s_connect_started_ms > connect_timeout_ms)) {
            int failed = s_connecting;
            /* BSSID-pinned attempt failed: retry same uplink unpinned
               once before counting a failure / cooling down. */
            if (s_connect_bssid_pinned && !s_unpinned_retry_done) {
                s_unpinned_retry_done = true;
                ESP_LOGW(TAG, "pinned connect failed (reason %d), "
                              "retrying unpinned", s_last_disconnect_reason);
                connect_to_ex(failed, "unpinned_retry", false);
                continue;
            }
            s_connecting = -1;
            on_uplink_failure(failed,
                early_terminal ? "auth_failed_fast" :
                s_sta_connected_evt ? "dhcp_dead" : "connect_timeout");
            /* v1.6.4 bounded escape: last-good first, cooldown
               never blocks returning there; after 15 s wandering
               only last-good, never another hopeless candidate. */
            int home = s_last_good_idx >= 0 &&
                       s_last_good_idx != failed
                       ? s_last_good_idx : s_previous;
            bool bound = s_escape_episode_start_ms &&
                logic_escape_bound_exceeded(
                    now - s_escape_episode_start_ms);
            if (home >= 0 && home != failed &&
                g_cfg.uplinks[home].ssid[0] &&
                g_cfg.uplinks[home].enabled &&
                (bound || !s_rollback_done)) {
                s_rollback_done = true;
                connect_to(home, "rollback");
            } else if (!bound) {
                int next = pick_escape_candidate_ex(failed, true);
                if (next >= 0) connect_to(next, "failover");
            }
            continue;
        }

        if (!g_cfg.configured || g_safe_mode) {
            led_set_state(g_safe_mode ? 5 : 1);
            continue;
        }

        /* v1.6.0 event-driven detection, no disruptive checks:
           - Passive first: NAT-forwarded traffic flowing (>=30pps)
             is proof; probes deferred, capped 15s (never forever).
           - Stall (was flowing, forwarded pkts stop 1.5s) or client
             join / got-IP / disconnect event: probe immediately.
           - Otherwise tiny parallel bundle (TCP+DNS+gw ICMP,
             450ms) every 500ms with clients, 5s without. No scan,
             no bandwidth, no AP touch: invisible to phone.
           - v1.6.3 feel-tuned: busy traffic (fw>=8) + all legs
             failing = user feels it now, 3 fails spaced 1s
             (~3-4s switch, CSA keeps phone attached); idle fw=0
             = 7 spaced 2.5s (~15s, 1-2s fade never switches;
             board: 3-in-a-fade at -71 idle dropped the phone).
             Association/DHCP structural events stay immediate. */
        bool traffic_flowing = s_st.ap_clients > 0 && s_fw_pps >= 30 &&
                               s_st.sta_has_ip;
        if (s_ap_client_join_evt) {
            s_ap_client_join_evt = false;
            s_probe_due = true; /* new client: prove path now */
        }
        /* v1.6.2 stall: pure decision with board health inputs.
           Burst-then-idle + healthy net/DNS = advisory only
           (log+probe, NEVER repair/switch). Latch TTL 15 s,
           log cooldown 60 s, healthy bundle clears latch+peak. */
        logic_stall_input_t stall_in = {
            .sustained_peak_pps = s_fw_peak_pps,
            .current_fw_pps = (int)s_fw_pps,
            .since_last_fw_ms = s_last_fw_ms
                ? (int)(now - s_last_fw_ms) : 999999,
            .clients = s_st.ap_clients,
            .sta_has_ip = s_st.sta_has_ip,
            .board_net_ok = s_last_net_ok,
            .board_dns_ok = s_last_dns_ok,
            .structural_bad = !s_st.ap_up || !s_dhcp_offer_applied ||
                              !s_nat_ok || !s_dns_offered[0],
            .probe_fail_streak = s_probe_fail_streak,
            .dns_fail_streak = s_dns_fail_streak,
            .gw_dns_fail_streak = s_gw_dns_fail_streak,
        };
        logic_stall_t stall_dec = logic_stall_decision(&stall_in);
        if (stall_dec != LOGIC_STALL_NONE && !s_stall_latched &&
            time_reached(now, s_stall_cooldown_until_ms) &&
            s_connecting < 0 && !s_scan_running) {
            s_stall_latched = true;
            s_stall_latched_ms = now;
            s_stall_peak_pps = s_fw_peak_pps;
            s_stall_cooldown_until_ms = now + 60000;
            s_probe_due = true; /* probe only; no disruptive action */
            char d[96];
            snprintf(d, sizeof(d),
                     "stall %s peak=%dpps fw=0 clients=%d net=%d dns=%d",
                     stall_dec == LOGIC_STALL_FAULT
                         ? "corroborated" : "advisory-no-repair",
                     s_stall_peak_pps, s_st.ap_clients,
                     s_last_net_ok, s_last_dns_ok);
            faultlog_add("stall", d);
        }
        bool confirm_due = s_confirm_at_ms &&
                           time_reached(now, s_confirm_at_ms) &&
                           s_connecting < 0 && s_st.sta_has_ip;
        if (traffic_flowing && !s_probe_due && !confirm_due &&
            time_reached(now, s_probe_next_ms)) {
            if (!s_probe_defer_since_ms) s_probe_defer_since_ms = now;
            int defer_s = (int)((now - s_probe_defer_since_ms) / 1000);
            if (logic_probe_defer_allowed(true, defer_s))
                s_probe_next_ms = now + 1000; /* passive proof, recheck cap */
            else
                s_probe_defer_since_ms = 0; /* cap hit: probe now */
        }
        /* v1.6.1 cadence: clients+busy (fw>=8) bundle max /3 s
           (confirm probes during dead detection exempt). */
        bool probe_busy_gate = s_st.ap_clients > 0 && s_fw_pps >= 8 &&
            !confirm_due && s_last_probe_ms &&
            now - s_last_probe_ms < 3000;
        /* v1.6.3: while a fail streak is building with clients,
           bundles are spaced 2.5 s apart -- regular 500 ms probes
           or probe_due events must not compress the debounce. */
        bool dead_spacing_gate = s_probe_fail_streak > 0 &&
            s_st.ap_clients > 0 && s_last_probe_ms &&
            now - s_last_probe_ms <
                (uint32_t)logic_dead_confirm_spacing_ms(
                    s_st.ap_clients, streak_fw_eff());
        if (s_st.sta_has_ip && s_connecting < 0 && !s_scan_running &&
            !probe_busy_gate && !dead_spacing_gate &&
            (s_probe_due || confirm_due ||
             time_reached(now, s_probe_next_ms))) {
            bool is_confirm = confirm_due && !s_probe_due;
            s_probe_due = false;
            s_confirm_at_ms = 0;
            s_last_probe_ms = now;
            s_heartbeat++;
            /* DNS leg: offered main; on fail try backup/gateway in
               confirm so a working resolver can be offered. */
            static int bundle_count;
            uint32_t bundle_start = now;
            bool gw_leg = is_confirm || (bundle_count++ % 4) == 0;
            probe_bundle_t b = probe_bundle(s_st.dns, gw_leg);
            if (!b.dns_ok && !b.dns_unknown && is_confirm) {
                /* v1.6.1: alt pass must UPDATE DHCP offer + refresh
                   clients, not mask dead offered DNS in health. */
                const char *alts[2] = { s_st.dns2, s_st.gateway };
                for (int i = 0; i < 2; i++) {
                    const char *alt = alts[i];
                    if (!alt[0] || strcmp(alt, s_st.dns) == 0 ||
                        dns_is_ap_ip(alt))
                        continue;
                    if (dns_probe_once(alt)) {
                        adopt_dns_offer(alt, "confirm_alt_dns");
                        b.dns_ok = true;
                        break;
                    }
                }
            }
            if (b.dns_ok && !s_dns_working[0])
                strlcpy(s_dns_working, s_st.dns, sizeof(s_dns_working));
            s_st.latency_gw_ms = b.gw_ok ? b.gw_rtt_ms : -1;
            s_st.latency_net_ms = b.net_ok ? b.rtt_ms : -1;
            s_st.loss_pct = b.gw_ok ? 0 : -1;
            if (!b.dns_unknown) s_st.dns_ok = b.dns_ok;
            if (b.dns_ok) s_dns_fail_streak = 0;
            else if (!b.dns_unknown) s_dns_fail_streak++;
            /* socket failure = unknown: streak untouched */
            s_last_net_ok = b.net_ok || (b.net_unknown && b.dns_ok);
            if (!b.dns_unknown) s_last_dns_ok = b.dns_ok;
            if (b.gw_ok || b.dns_ok) s_gw_dns_fail_streak = 0;
            else if (gw_leg && !b.dns_unknown)
                s_gw_dns_fail_streak++; /* gw+dns both dead round */
            if (b.net_ok && b.dns_ok) {
                /* Healthy net+DNS bundle clears stall latch+peak. */
                s_stall_latched = false;
                s_fw_peak_pps = 0;
            }
            if (b.gw_ok) s_icmp_blocked_until_ms = 0;
            logic_probe_verdict_t verdict = logic_probe_verdict(
                b.net_ok, b.net_unknown, b.dns_ok, b.dns_unknown,
                b.gw_ok, traffic_flowing);
            bool bundle_inconclusive =
                verdict == LOGIC_PROBE_INCONCLUSIVE;
            int dead_needed = logic_dead_declare_streak(
                s_st.ap_clients, streak_fw_eff());
            /* v1.6.3: only a DECLARED dead fault counts as dead
               for confirm-clear + recovery logs. A single failed
               bundle that recovers is a fade, not an episode. */
            bool declared_dead = logic_fault_is_dead(s_fault);
            bool was_dead = declared_dead;
            bool bundle_ok = false;
            if (bundle_inconclusive) {
                static uint32_t sock_log_ms;
                if (!sock_log_ms || now - sock_log_ms > 60000) {
                    sock_log_ms = now;
                    faultlog_add("probe",
                        "socket failure inconclusive, not internet dead");
                }
                if (was_dead) s_confirm_at_ms = now + 500;
            } else if (verdict == LOGIC_PROBE_OK) {
                s_ok_pass_streak++;
                if (logic_confirm_cleared(s_ok_pass_streak, was_dead)) {
                    bundle_ok = true;
                    s_ok_pass_streak = 0;
                } else {
                    /* Confirm-clear needs 2 passes: first pass
                       alone never clears a dead episode. */
                    s_confirm_at_ms = now + 500;
                    if (logic_recovery_log_allowed(declared_dead))
                        faultlog_add("internet",
                            "recovery pass 1/2, awaiting confirm-clear");
                }
            } else {
                s_ok_pass_streak = 0;
            }
            if (bundle_ok) {
                if (logic_recovery_log_allowed(declared_dead))
                    faultlog_add("internet",
                                 "recovered confirm-clear 2/2, no switch");
                s_probe_fail_streak = 0;
                s_streak_fw_pps = 0;
                s_dead_since_ms = 0;
                s_dead_confirm_stage = 0;
                s_dead_episode_counted = false;
                s_st.captive_suspected = false;
                s_captive_since_ms = 0;
                if (s_validate_idx >= 0 &&
                    s_validate_idx == s_st.current_uplink) {
                    {
                        char vd[96];
                        snprintf(vd, sizeof(vd),
                            "post-switch internet OK clients=%d deauth=%d ch=%d",
                            s_st.ap_clients, s_st.deauth_done,
                            s_st.channel);
                        faultlog_add("validate", vd);
                    }
                    if (s_got_ip_ms)
                        s_st.validate_ms = now_ms() - s_got_ip_ms;
                    s_last_good_idx = s_validate_idx;
                    s_escape_episode_start_ms = 0;
                    if (s_optimistic_idx == s_validate_idx) {
                        s_optimistic_validated = true;
                        s_optimistic_validate_until_ms = 0;
                        faultlog_add("lease",
                            "cached lease validated by probe");
                    }
                    s_validate_idx = -1;
                    s_validate_prev = -1;
                }
            } else if (verdict == LOGIC_PROBE_FAIL) {
                if (s_probe_fail_streak == 0) {
                    /* Traffic flowing then collapsing before the
                       first fail still counts busy (user was
                       active seconds ago), not idle-patient. */
                    s_streak_fw_pps = (int)s_fw_pps;
                    if (s_fw_peak_pps > s_streak_fw_pps &&
                        s_last_fw_ms && now - s_last_fw_ms < 5000)
                        s_streak_fw_pps = s_fw_peak_pps;
                }
                else if ((int)s_fw_pps > s_streak_fw_pps)
                    s_streak_fw_pps = (int)s_fw_pps;
                s_probe_fail_streak++;
                if (!s_dead_since_ms) {
                    s_dead_since_ms = now;
                    s_dead_confirm_stage = 0;
                    s_fault_since_ms = now;
                } else if (is_confirm) {
                    s_dead_confirm_stage++;
                }
                if (s_probe_fail_streak < dead_needed) {
                    s_confirm_at_ms = now +
                        (uint32_t)logic_dead_confirm_spacing_ms(
                            s_st.ap_clients, streak_fw_eff());
                } else {
                    /* Captive check once, only on proven net fail;
                       verdict expires 90s, never blocks forever. */
                    if (!b.net_ok && b.dns_ok &&
                        (!s_last_captive_ms ||
                         now - s_last_captive_ms > 300000)) {
                        s_last_captive_ms = now;
                        int cap = captive_check();
                        s_st.captive_suspected = (cap == 0);
                        if (s_st.captive_suspected &&
                            !s_captive_since_ms)
                            s_captive_since_ms = now;
                    }
                }
            }
            /* Classify fault (dns+gw, client-path, captive expiry) */
            {
                bool captive_active = s_st.captive_suspected &&
                    !logic_captive_expired(s_captive_since_ms
                        ? (int)((now - s_captive_since_ms) / 1000) : 0);
                if (s_st.captive_suspected && !captive_active) {
                    s_st.captive_suspected = false;
                    s_captive_since_ms = 0;
                    faultlog_add("captive",
                                 "captive verdict expired, ladder resumes");
                }
                bool cp_bad = client_path_check(now);
                logic_fault_input_t fi = {
                    .sta_connected = s_st.sta_connected,
                    .sta_has_ip = s_st.sta_has_ip,
                    .net_ok = b.net_ok, .dns_ok = b.dns_ok,
                    .gw_ok = b.gw_ok || !gw_leg ||
                             time_reached(now, s_icmp_blocked_until_ms) == false,
                    .captive = captive_active,
                    /* v1.6.2: decision already vetoes soft evidence
                       on healthy net+DNS; healthy probes must not
                       CREATE the fault. */
                    .client_path_bad = cp_bad,
                    .traffic_flowing = traffic_flowing,
                    .dns_fail_streak = s_dns_fail_streak,
                    .clients = s_st.ap_clients,
                };
                /* Confirm-clear meters escalation: recovery pass
                   1/2 (verdict OK, bundle_ok false) keeps the dead
                   fault until pass 2; only bundle_ok reclassifies
                   healthy. Ladder defense handles false client_path. */
                logic_fault_t nf = bundle_inconclusive ? s_fault
                    : ((logic_dead_declared(s_probe_fail_streak,
                            s_st.ap_clients, streak_fw_eff()) &&
                        verdict == LOGIC_PROBE_FAIL) || bundle_ok)
                    ? logic_classify_fault(&fi) : s_fault;
                if (bundle_ok && !cp_bad) nf = LOGIC_FAULT_HEALTHY;
                if (nf == LOGIC_FAULT_ICMP_BLOCKED) {
                    s_icmp_blocked_until_ms = now + 3600000;
                    nf = LOGIC_FAULT_HEALTHY; /* ping blocked only */
                }
                if (nf != s_fault) {
                    char d[96];
                    snprintf(d, sizeof(d),
                             "fault %s->%s net=%d dns=%d gw=%d clients=%d fw=%u",
                             logic_fault_name(s_fault),
                             logic_fault_name(nf), b.net_ok, b.dns_ok,
                             b.gw_ok, s_st.ap_clients, (unsigned)s_fw_pps);
                    faultlog_add("fault", d);
                    s_fault = nf;
                    if (logic_fault_is_dead(nf) && !s_fault_since_ms)
                        s_fault_since_ms = s_dead_since_ms
                            ? s_dead_since_ms : now;
                    if (nf == LOGIC_FAULT_HEALTHY) {
                        s_fault_since_ms = 0;
                        s_ladder_stage = 0;
                        s_ladder_done_mask = 0;
                        s_ladder_signature = -1;
                    }
                }
                if (!bundle_inconclusive)
                    s_st.internet_ok = bundle_ok && s_nat_ok &&
                                       s_st.ap_up && !cp_bad;
                s_st.board_net_ok = b.net_ok ||
                    (b.net_unknown && b.dns_ok);
            }
            /* History EWMA v1.6.2 (captive never punishes):
               - record verdict==OK, not bundle_ok (recovery pass
                 1/2 was counted as FAILURE: success dragged to 61%)
               - no throttle bypass: 1 sample / 10 s for ok AND fail
               - confirm/recovery/ladder probes excluded; a dead
                 episode is counted ONCE at declaration (streak 3)
               - steady gate: >=10 s since got-IP and switch,
                 post-switch validation done */
            static uint32_t hist_last_ms;
            {
                bool steady_time =
                    (!s_got_ip_ms || now - s_got_ip_ms >= 10000) &&
                    (!s_last_switch_ms ||
                     now - s_last_switch_ms >= 10000) &&
                    s_validate_idx < 0;
                bool throttle_ok = !hist_last_ms ||
                                   now - hist_last_ms >= 10000;
                bool record_ok = steady_time && throttle_ok &&
                    !is_confirm && !was_dead &&
                    s_ladder_stage == 0 &&
                    !logic_fault_is_dead(s_fault) &&
                    verdict == LOGIC_PROBE_OK;
                bool record_dead = steady_time && throttle_ok &&
                    verdict == LOGIC_PROBE_FAIL &&
                    s_probe_fail_streak == dead_needed &&
                    !s_dead_episode_counted;
                if (verdict == LOGIC_PROBE_FAIL &&
                    s_probe_fail_streak >= dead_needed)
                    s_dead_episode_counted = true; /* once/episode */
                if (s_st.current_uplink >= 0 &&
                    !s_st.captive_suspected && !bundle_inconclusive &&
                    (record_ok || record_dead)) {
                    hist_last_ms = now;
                    int cur = s_st.current_uplink;
                    ensure_hist(cur);
                    logic_hist_probe(&s_hist[cur],
                                     verdict == LOGIC_PROBE_OK,
                                     b.net_ok ? b.rtt_ms : -1,
                                     b.gw_ok ? b.gw_rtt_ms : -1);
                    s_hist_updated_ms[cur] = now;
                    config_lock();
                    g_cfg.uplinks[cur].last_rssi = (int8_t)s_st.rssi;
                    g_cfg.uplinks[cur].last_channel =
                        (uint8_t)s_st.channel;
                    config_unlock();
                }
                /* Throughput: steady demand sample only, own 4 s
                   gate, saturation proof attached (else low rate
                   is demand and floors at unknown in scoring). */
                if (s_st.current_uplink >= 0 && steady_time &&
                    verdict == LOGIC_PROBE_OK && !was_dead &&
                    s_fw_pps >= 30 &&
                    (!s_tp_prev_ms || now - s_tp_prev_ms >= 4000)) {
                    int cur = s_st.current_uplink;
                    ensure_hist(cur);
                    int sat_s = s_sat_since_ms
                        ? (int)((now - s_sat_since_ms) / 1000) : 0;
                    int baseline = s_hist[cur].gw_rtt_ewma_ms >= 0
                        ? (int)s_hist[cur].gw_rtt_ewma_ms + 15 : -1;
                    bool sat = logic_saturation_proof(
                        (int)s_fw_pps, sat_s,
                        s_hist[cur].net_rtt_ewma_ms, baseline);
                    logic_hist_throughput_at(&s_hist[cur],
                                             s_fw_pps * 4, now, sat);
                    s_tp_prev_ms = now;
                }
            }
            s_probe_next_ms = bundle_start +
                (uint32_t)logic_probe_interval_ms(s_st.ap_clients,
                                                  (int)s_fw_pps);
            s_heartbeat++;
        }
        /* Uplink lost / no-IP: event-driven, fastest same retry,
           then ladder escape. No dwell, no 30s gate. */
        if (s_connecting < 0 && g_cfg.configured &&
            s_st.current_uplink >= 0 &&
            (!s_sta_connected_evt || s_connected_no_ip_since_ms)) {
            uint32_t since = s_disconnected_since_ms
                ? s_disconnected_since_ms
                : s_connected_no_ip_since_ms;
            if (since && now - since > 1500 &&
                s_fault != LOGIC_FAULT_UPLINK_LOST &&
                s_fault != LOGIC_FAULT_DHCP_DEAD) {
                s_fault = s_sta_connected_evt
                    ? LOGIC_FAULT_DHCP_DEAD : LOGIC_FAULT_UPLINK_LOST;
                s_fault_since_ms = since;
                s_st.internet_ok = false;
                faultlog_add("fault", s_sta_connected_evt
                             ? "dhcp_dead event" : "uplink_lost event");
            }
        }
        if (s_connecting < 0 && s_st.sta_has_ip &&
            s_fault == LOGIC_FAULT_UPLINK_LOST)
            s_fault = LOGIC_FAULT_HEALTHY;
        recovery_ladder(now);
        (void)last_emergency_ms; (void)last_retry_ms;
        if (s_connecting >= 0) {
            /* ladder/connect in progress: skip opportunistic eval */
        } else
        if (((now - last_eval_ms > (now < 120000 ? 15000 :
                                     low_latency() ? 15000 : 30000)) ||
             s_eval_due) && s_connecting < 0 && s_st.sta_has_ip) {
            last_eval_ms = now;
            s_eval_due = false;
            (void)client_path_check(now);
            apply_tx_power(); /* brownout ladder step-up, change-only */
            int pinned = g_cfg.pin_index >= 0 ? g_cfg.pin_index : s_temp_pin;
            /* Degraded-uplink targeted scan EVEN WITH CLIENTS:
               logic_degraded_ex (score/RSSI/measured RTT/speed/success),
               max 1/5 min (1/2 min low-latency). Traffic gate raised
               1600 -> 6000 kbps in v1.3.0: a near-slow uplink saturated
               at ~2 Mbps is exactly the case that must rescan to find
               far-fast, and the old gate blocked it while in use. */
            /* v1.5.4 periodic re-eval: boot re-eval ~45 s after boot
               (wrong boot pick corrected within ~60 s), then every
               3-4 min while current RSSI <=-68 EVEN IF score OK
               (score74/-70 was not degraded, so v1.5.3 waited for
               the 15 min idle scan: next_scan 939 s). Idle-traffic
               only, gentle targeted scan; decision logged when the
               scan lands (see candidate evaluation below). */
            {
                int reeval_iv = logic_reeval_interval_s(s_st.rssi,
                                                        low_latency());
                bool boot_due = !s_last_reeval_scan_ms &&
                                now >= 45000 && now <= 180000;
                bool weak_due = reeval_iv > 0 &&
                    ((s_last_reeval_scan_ms &&
                      now - s_last_reeval_scan_ms >=
                          (uint32_t)reeval_iv * 1000) ||
                     (!s_last_reeval_scan_ms && now > 180000));
                if (pinned < 0 && enabled_uplink_count() >= 2 &&
                    s_st.current_uplink >= 0 && !s_scan_running &&
                    !s_reeval_pending && (boot_due || weak_due) &&
                    logic_auto_scan_allowed(s_st.ap_clients,
                        client_seen_age_s(), s_connecting >= 0) &&
                    (!s_last_auto_scan_ms ||
                     now - s_last_auto_scan_ms >= 600000)) {
                    s_last_auto_scan_ms = now;
                    if (s_st.throughput_kbps <= 256 &&
                        !s_st.busy_traffic) { /* v1.5.5: no scan in call */
                        if (reeval_scan_start(now, boot_due))
                            s_last_degraded_scan_ms = now;
                    } else if (!s_reeval_defer_logged) {
                        /* Never scan mid-traffic/speed-test; retry
                           next eval, log the defer once per cycle. */
                        s_reeval_defer_logged = true;
                        reeval_log("defer-traffic",
                                   s_st.current_uplink, s_st.score,
                                   -1, 0, 0);
                    }
                }
            }
            if (s_st.degraded && !s_scan_running &&
                logic_auto_scan_allowed(s_st.ap_clients,
                    client_seen_age_s(), false) &&
                enabled_uplink_count() >= 2 &&
                !s_st.busy_traffic &&
                s_st.throughput_kbps <= 256 && /* v1.5.1: never scan mid-traffic/speed-test; defer to idle */
                (!s_last_degraded_scan_ms ||
                 now - s_last_degraded_scan_ms >
                    (low_latency() ? 180000 : 300000))) {
                s_last_degraded_scan_ms = now;
                char d[96];
                snprintf(d, sizeof(d),
                         "degraded score=%d rssi=%d clients=%d: targeted scan",
                         s_st.score, s_st.rssi, s_st.ap_clients);
                faultlog_add("degraded", d);
                if (start_scan(false) && pinned < 0) {
                    /* Fresh scan doubles as the re-eval: log its
                       decision, reset the weak-reeval timer so the
                       two scans never alternate every ~2 min. */
                    s_last_reeval_scan_ms = now;
                    s_reeval_pending = true;
                }
            }
            /* Same-SSID BSSID roam: a much stronger AP/mesh node with
               the same SSID appeared in the fresh scan. Reconnecting
               pins that BSSID (connect_to uses fresh scan). Hysteresis
               +12 dB, dwell 2 min, roam cooldown 10 min, low traffic. */
            if (s_st.current_uplink >= 0 && s_st.ap_clients == 0 &&
                s_scan_done_ms && now - s_scan_done_ms < 60000 &&
                (s_st.degraded || s_st.rssi < -70) &&
                s_st.throughput_kbps <= 256 &&
                now - s_last_switch_ms > 120000 &&
                (!s_last_roam_ms || now - s_last_roam_ms > 600000)) {
                int best_rssi = -100;
                uint8_t best_bssid[6] = {0};
                for (int i = 0; i < s_scan_count; i++) {
                    if (is_own_ap_bssid(s_scan[i].bssid)) continue;
                    if (strcmp((char *)s_scan[i].ssid,
                               s_st.current_ssid) != 0) continue;
                    if (s_scan[i].rssi > best_rssi) {
                        best_rssi = s_scan[i].rssi;
                        memcpy(best_bssid, s_scan[i].bssid, 6);
                    }
                }
                if (best_rssi >= s_st.rssi + 12 && budget_ok() &&
                    memcmp(best_bssid, s_current_bssid, 6) != 0) {
                    budget_spend();
                    s_last_roam_ms = now;
                    char d[96];
                    snprintf(d, sizeof(d),
                             "roam %s rssi %d -> %d (stronger BSSID)",
                             s_st.current_ssid, s_st.rssi, best_rssi);
                    faultlog_add("roam", d);
                    connect_to(s_st.current_uplink, "bssid_roam");
                }
            }
            if (pinned < 0) {
                if (!s_st.busy_traffic &&
                    logic_auto_scan_allowed(s_st.ap_clients,
                        client_seen_age_s(), false) &&
                    !(g_brownout_this_boot && now < 600000) &&
                    enabled_uplink_count() >= 2 &&
                    time_reached(now, s_next_idle_scan_ms)) {
                    s_next_idle_scan_ms = now + jitter_ms(900000);
                    /* targeted, idle, 15min+jitter; a weak current
                       makes it a re-eval too (decision logged) */
                    if (start_scan(false) && s_st.rssi <= -68 &&
                        !s_reeval_pending) {
                        s_last_reeval_scan_ms = now;
                        s_reeval_pending = true;
                    }
                }
                int cur = s_st.current_uplink;
                /* Re-eval decision owed once its scan has landed
                   (or failed/timed out: scan no longer running). */
                bool reeval_owed = s_reeval_pending && !s_scan_running;
                if (cur >= 0 && s_connecting >= 0) {
                    /* BSSID roam just started a reconnect: never
                       stack a second switch in the same eval. */
                    if (reeval_owed) {
                        s_reeval_pending = false;
                        reeval_log("defer-roam", cur, s_st.score,
                                   -1, 0, 0);
                    }
                } else if (cur >= 0 &&
                           logic_opportunistic_switch_allowed(
                               s_st.ap_clients,
                               logic_fault_is_dead(s_fault))) {
                    logic_score_parts_t cur_parts;
                    current_parts(&cur_parts);
                    int dwell = s_last_switch_ms ? (int)((now - s_last_switch_ms) / 1000) : 0;
                    /* Busy = low-rate traffic (possible call/game).
                       Bulk traffic on a slow link is the reason to
                       switch, not a reason to defer forever. */
                    bool busy_switch = s_st.busy_traffic &&
                                       s_st.throughput_kbps < 3000;
                    if (s_trial_idx >= 0 && s_trial_idx != cur) {
                        /* Moved on (emergency/pin/user): no verdict
                           against an uplink we are no longer on. */
                        s_trial_idx = -1;
                        s_trial_prev = -1;
                        faultlog_add("reeval",
                                     "trial-cancelled moved-on");
                    }
                    /* v1.5.4 trial verdict: 90 s after a 6 dB trial,
                       roll back if worse than the pre-trial baseline.
                       Busy low-rate traffic defers the verdict up to
                       +120 s (never when internet is unproven). */
                    if (s_trial_idx == cur &&
                        time_reached(now, s_trial_deadline_ms) &&
                        !(busy_switch && s_st.internet_ok &&
                          !time_reached(now,
                                        s_trial_deadline_ms + 120000))) {
                        int prev = s_trial_prev;
                        int prev_score = s_trial_prev_score;
                        int prev_rssi = s_trial_prev_rssi;
                        s_trial_idx = -1;
                        s_trial_prev = -1;
                        if (reeval_owed) {
                            s_reeval_pending = false;
                            reeval_log("defer-verdict", cur,
                                       cur_parts.total, -1, 0, 0);
                        }
                        bool worse = logic_trial_worse(
                            prev_score, prev_rssi, cur_parts.total,
                            s_st.rssi, s_st.internet_ok);
                        if (worse && prev >= 0 &&
                            g_cfg.uplinks[prev].ssid[0] &&
                            g_cfg.uplinks[prev].enabled &&
                            time_reached(now, s_cooldown_until[prev])) {
                            s_trial_cooldown_until[cur] =
                                now + 3600000; /* no re-trial 1 h */
                            reeval_log("rollback", cur, cur_parts.total,
                                       prev, prev_score, prev_rssi);
                            connect_to(prev, "reeval_trial_rollback");
                        } else if (worse) {
                            s_trial_cooldown_until[cur] = now + 3600000;
                            reeval_log("stay-norollback", cur,
                                       cur_parts.total, prev,
                                       prev_score, prev_rssi);
                        } else {
                            reeval_log("keep", cur, cur_parts.total,
                                       prev, prev_score, prev_rssi);
                        }
                    } else if (s_explore_prev >= 0 &&
                               s_explore_prev != cur &&
                               time_reached(now, s_explore_deadline_ms)) {
                        /* Exploration trial verdict: after 90 s on
                           the trial uplink, return if it measured
                           clearly worse than prev history. */
                        int prev = s_explore_prev;
                        s_explore_prev = -1;
                        if (reeval_owed) {
                            s_reeval_pending = false;
                            reeval_log("defer-verdict", cur,
                                       cur_parts.total, -1, 0, 0);
                        }
                        bool vis;
                        int prev_score = candidate_score(prev, &vis,
                                                         NULL, NULL);
                        if (vis && g_cfg.uplinks[prev].enabled &&
                            time_reached(now, s_cooldown_until[prev]) &&
                            cur_parts.total + 8 < prev_score &&
                            !busy_switch) {
                            faultlog_add("explore",
                                         "trial slower, returning");
                            connect_to(prev, "explore_return_slower");
                        } else {
                            faultlog_add("explore",
                                         "trial kept (not worse)");
                        }
                    } else {
                        int best = -1, best_score = -1, best_rssi_c = -100;
                        bool best_clearly = false;
                        int trial_best = -1, trial_score = -1;
                        int trial_rssi_c = -100;
                        int log_best = -1, log_score = 0, log_rssi = -100;
                        logic_trial_t log_trial = LOGIC_TRIAL_NO_6DB;
                        /* Evaluate every visible candidate: a
                           same-channel runner-up can pass when the
                           diff-channel best cannot. Also track the
                           strongest visible candidate (re-eval log
                           reason) and the best 6 dB trial target. */
                        for (int i = 0; i < MAX_UPLINKS; i++) {
                            if (i == cur || !g_cfg.uplinks[i].ssid[0] ||
                                !g_cfg.uplinks[i].enabled ||
                                !time_reached(now, s_cooldown_until[i])) continue;
                            bool vis; int cand_chan = 0, cand_rssi = -100;
                            logic_score_parts_t cand_parts;
                            int cand_score = candidate_score_ex(
                                i, &vis, &cand_rssi, &cand_chan, &cand_parts);
                            if (!vis) continue;
                            bool clearly = logic_clearly_better(
                                cur_parts.total, s_st.rssi,
                                cand_score, cand_rssi, dwell,
                                (int)(now / 1000), busy_switch);
                            /* v1.5.5 gate (2026-12-30 switch to weaker
                               UplinkB): never opportunistically switch
                               to a materially weaker candidate, never
                               on a stale scan, never while a probe
                               failure is unconfirmed (one dip must
                               not flip the uplink; emergency decides
                               proven-dead with logged evidence). */
                            int hist_age_s = s_hist_updated_ms[i]
                                ? (int)((now - s_hist_updated_ms[i]) / 1000)
                                : -1;
                            bool gate_blocked =
                                logic_weaker_blocked(
                                    s_st.rssi, cand_rssi,
                                    cand_parts.throughput -
                                        cur_parts.throughput,
                                    hist_age_s) ||
                                !s_scan_done_ms ||
                                now - s_scan_done_ms > 120000 ||
                                (s_dead_since_ms &&
                                 !logic_dead_declared(
                                     s_probe_fail_streak,
                                     s_st.ap_clients,
                                     streak_fw_eff()));
                            if (gate_blocked) clearly = false;
                            if (!gate_blocked && (clearly || logic_should_switch_ex(
                                    &cur_parts, &cand_parts,
                                    cand_chan == s_st.channel,
                                    g_cfg.sensitivity, dwell, false,
                                    busy_switch)) &&
                                cand_score > best_score) {
                                best = i;
                                best_score = cand_score;
                                best_rssi_c = cand_rssi;
                                best_clearly = clearly;
                            }
                            int cd_left =
                                time_reached(now,
                                             s_trial_cooldown_until[i])
                                    ? 0
                                    : (int)((int32_t)(
                                          s_trial_cooldown_until[i] -
                                          now) / 1000);
                            /* v1.6.1: weak + >=4dB + degraded measured;
                               this block is no-clients only (dead
                               escape is ladder, never trial). */
                            logic_trial_t td = logic_trial_decision(
                                cur_parts.total, s_st.rssi,
                                cand_score, cand_rssi, dwell,
                                (int)(now / 1000), busy_switch,
                                g_cfg.sensitivity, budget_ok(), cd_left,
                                s_st.degraded);
                            if (td == LOGIC_TRIAL_OK && !gate_blocked &&
                                cand_score > trial_score) {
                                trial_best = i;
                                trial_score = cand_score;
                                trial_rssi_c = cand_rssi;
                            }
                            if (cand_rssi > log_rssi) {
                                log_best = i;
                                log_score = cand_score;
                                log_rssi = cand_rssi;
                                log_trial = td;
                            }
                        }
                        if (best >= 0 && !best_clearly &&
                            s_confirm_idx != best) {
                            s_confirm_idx = best; s_confirm_count = 1;
                            char d[120];
                            snprintf(d, sizeof(d),
                                "confirm 1/2 cur %s %d/%d cand %s %d/%d "
                                "scan_age=%us streak=%d",
                                s_st.current_ssid, s_st.rssi,
                                cur_parts.total,
                                g_cfg.uplinks[best].ssid, best_rssi_c,
                                best_score,
                                (unsigned)((now - s_scan_done_ms) / 1000),
                                s_probe_fail_streak);
                            faultlog_add("switch_decision", d);
                            best = -2; /* wait next eval to confirm */
                        }
                        if (best >= 0 && (budget_ok() || best_clearly)) {
                            s_confirm_idx = -1; s_confirm_count = 0;
                            budget_spend();
                            {
                                char d[120];
                                snprintf(d, sizeof(d),
                                    "switch cur %s %d/%d -> %s %d/%d "
                                    "clearly=%d scan_age=%us streak=%d",
                                    s_st.current_ssid, s_st.rssi,
                                    cur_parts.total,
                                    g_cfg.uplinks[best].ssid,
                                    best_rssi_c, best_score,
                                    best_clearly ? 1 : 0,
                                    (unsigned)((now - s_scan_done_ms) / 1000),
                                    s_probe_fail_streak);
                                faultlog_add("switch_decision", d);
                            }
                            if (reeval_owed) {
                                s_reeval_pending = false;
                                reeval_log(best_clearly
                                               ? "trial-clearly"
                                               : "switch-better",
                                           cur, cur_parts.total, best,
                                           best_score, best_rssi_c);
                            }
                            connect_to(best, best_clearly
                                       ? "clearly_better_uplink"
                                       : "better_uplink");
                            /* v1.5.5: EVERY opportunistic switch is a
                               trial with auto-return if worse; the
                               old weak->strong condition left a
                               switch DOWN to weaker UplinkB with no
                               verdict and no way back. */
                            trial_begin(best, cur, cur_parts.total,
                                        s_st.rssi, now);
                        } else if (trial_best >= 0 && best != -2) {
                            /* +4 dB weak trial (dwell/budget/cooldown
                               already decided in logic_trial_decision;
                               clearly-better may break budget). */
                            budget_spend();
                            s_reeval_pending = false;
                            reeval_log("trial", cur, cur_parts.total,
                                       trial_best, trial_score,
                                       trial_rssi_c);
                            connect_to(trial_best, "reeval_trial_4db");
                            trial_begin(trial_best, cur,
                                        cur_parts.total, s_st.rssi, now);
                        } else {
                            if (reeval_owed) {
                                s_reeval_pending = false;
                                if (log_best >= 0)
                                    reeval_log(
                                        trial_reason_str(log_trial),
                                        cur, cur_parts.total, log_best,
                                        log_score, log_rssi);
                                else
                                    reeval_log("stay-none", cur,
                                               cur_parts.total, -1, 0, 0);
                            }
                            if (best != -2 && s_explore_prev < 0 && budget_ok() &&
                                !(g_brownout_this_boot &&
                                  now < 600000) &&
                                (!s_last_explore_global_ms ||
                                 now - s_last_explore_global_ms >
                                     7200000)) {
                            /* No proven-better candidate and current
                               is proven slow: trial an unmeasured
                               saved WiFi so it can earn history.
                               Bounded: 6 h per candidate, 2 h
                               global, validation + return-if-slower. */
                            uplink_hist_t cur_h;
                            effective_hist(cur, &cur_h);
                            int trial = -1, trial_rssi = -100;
                            for (int i = 0; i < MAX_UPLINKS; i++) {
                                if (i == cur ||
                                    !g_cfg.uplinks[i].ssid[0] ||
                                    !g_cfg.uplinks[i].enabled ||
                                    !time_reached(now, s_cooldown_until[i]) ||
                                    (s_last_explore_ms[i] &&
                                     now - s_last_explore_ms[i] <
                                         21600000))
                                    continue;
                                bool vis; int cand_rssi = 0;
                                candidate_score(i, &vis, &cand_rssi,
                                                NULL);
                                if (!vis) continue;
                                uplink_hist_t ch;
                                effective_hist(i, &ch);
                                bool measured =
                                    ch.throughput_kbps_ewma > 0 &&
                                    s_hist_updated_ms[i] &&
                                    now - s_hist_updated_ms[i] <
                                        86400000;
                                int cd_left = s_last_explore_ms[i]
                                    ? (int)(21600 - (now -
                                        s_last_explore_ms[i]) / 1000)
                                    : 0;
                                if (logic_should_explore2(
                                        cur_parts.total,
                                        cur_h.throughput_kbps_ewma,
                                        cur_h.net_rtt_ewma_ms, cand_rssi,
                                        measured, g_cfg.sensitivity,
                                        dwell, busy_switch,
                                        s_st.ap_clients,
                                        s_degraded_since_ms
                                            ? (int)((now -
                                                s_degraded_since_ms) / 1000)
                                            : 0,
                                        (int)(now / 1000),
                                        cd_left) &&
                                    cand_rssi > trial_rssi) {
                                    trial = i;
                                    trial_rssi = cand_rssi;
                                }
                            }
                            if (trial >= 0) {
                                budget_spend();
                                s_last_explore_ms[trial] = now;
                                s_last_explore_global_ms = now;
                                char d[96];
                                snprintf(d, sizeof(d),
                                         "current proven slow "
                                         "(%u kbps seen), trialling %s",
                                         (unsigned)cur_h
                                             .throughput_kbps_ewma,
                                         g_cfg.uplinks[trial].ssid);
                                faultlog_add("explore", d);
                                connect_to(trial,
                                           "explore_faster_unknown");
                                s_explore_prev = cur;
                                s_explore_deadline_ms = now + 90000;
                            }
                            }
                        }
                    }
                } else if (reeval_owed) {
                    s_reeval_pending = false;
                    faultlog_add("reeval", "stay-nocur no current uplink");
                }
            } else {
                if (s_reeval_pending && !s_scan_running) {
                    /* Pinned after the re-eval scan started: the
                       decision is still logged, pin wins. */
                    s_reeval_pending = false;
                    if (s_st.current_uplink >= 0)
                        reeval_log("stay-pinned",
                                   s_st.current_uplink, s_st.score,
                                   -1, 0, 0);
                }
                if (pinned != s_st.current_uplink &&
                    (s_st.ap_clients == 0 || logic_fault_is_dead(s_fault)) &&
                    g_cfg.uplinks[pinned].ssid[0] &&
                    g_cfg.uplinks[pinned].enabled &&
                    time_reached(now, s_cooldown_until[pinned]) &&
                    now - s_last_switch_ms > 120000)
                    connect_to(pinned, "pin_return");
            }
        }
        led_set_state(s_st.internet_ok && s_st.sta_connected ? 2 :
                      s_st.sta_connected ? 4 : 3);
    }
}

void wifi_mgr_start(void)
{
    s_st.current_uplink = -1;
    s_st.latency_gw_ms = -1;
    s_st.latency_net_ms = -1;
    s_st.dns_ok = false;
    s_st.loss_pct = -1;
    s_st.bandwidth_mhz = 20;
    s_st.secondary_channel = 0;
    strlcpy(s_st.phy, "none", sizeof(s_st.phy));
    s_st.tx_power_qdbm = 0;
    s_st.score = 0;
    s_st.degraded = false;
    s_st.best_candidate = -1;
    s_st.hist_latency_ms = -1;
    s_st.hist_success_pct = -1;
    strlcpy(s_st.score_explain, "starting", sizeof(s_st.score_explain));
    for (int i = 0; i < MAX_UPLINKS; i++) {
        s_st.uplink_score[i] = -1;
        s_hist_ssid[i][0] = 0;
        ensure_hist(i); /* seed EWMA from persisted ok/fail */
    }
    /* Deadline vars start at boot time, not 0 (wrap-safe compares). */
    for (int i = 0; i < MAX_UPLINKS; i++) {
        s_cooldown_until[i] = now_ms();
        s_trial_cooldown_until[i] = now_ms();
    }
    s_same_retry_ms = now_ms();
    s_probe_next_ms = now_ms();
    s_next_idle_scan_ms = now_ms() + jitter_ms(900000);
    strlcpy(s_st.why_reason, "starting", sizeof(s_st.why_reason));
    strlcpy(s_st.channel_advice, s_channel_advice,
            sizeof(s_st.channel_advice));
    s_st.next_scan_s = 0;
    s_st.ap_client_rssi = 0;
    ap_ip_str(s_st.ap_ip, sizeof(s_st.ap_ip));
    esp_netif_init();
    esp_event_loop_create_default();
    s_sta_netif = esp_netif_create_default_wifi_sta();
    s_ap_netif = esp_netif_create_default_wifi_ap();
    wifi_init_config_t cfg = WIFI_INIT_CONFIG_DEFAULT();
    ESP_ERROR_CHECK(esp_wifi_init(&cfg));
    esp_wifi_set_storage(WIFI_STORAGE_RAM);
    esp_event_handler_instance_register(WIFI_EVENT, ESP_EVENT_ANY_ID, on_wifi_event, NULL, NULL);
    esp_event_handler_instance_register(IP_EVENT, ESP_EVENT_ANY_ID, on_ip_event, NULL, NULL);
    ESP_ERROR_CHECK(esp_wifi_set_mode(WIFI_MODE_APSTA));
    /* v1.6.1: HT20 both STA+AP BEFORE esp_wifi_start, permanent.
       No set_bandwidth after AP up / at got-IP / runtime at all:
       that call restarts the SoftAP and drops STA (reason 8). */
    {
        esp_err_t bw1 = esp_wifi_set_bandwidth(WIFI_IF_STA, WIFI_BW20);
        esp_err_t bw2 = esp_wifi_set_bandwidth(WIFI_IF_AP, WIFI_BW20);
        ESP_LOGI(TAG, "HT20 permanent pre-start sta=%s ap=%s",
                 esp_err_to_name(bw1), esp_err_to_name(bw2));
        if (bw1 != ESP_OK || bw2 != ESP_OK)
            faultlog_add("bandwidth", "pre-start HT20 set FAILED");
    }
    wifi_mgr_apply_ap_settings();
    ap_ip_apply();
    ESP_ERROR_CHECK(esp_wifi_start());
    s_wifi_started = true;
    ap_ip_apply(); /* enforce configured AP IP after driver start (v1.0.1) */
    /* Power save OFF verified: PS_NONE (STA); SoftAP has no PS mode.
       apply_ap_settings re-asserts it and applies country -> max TX
       in that order, now that WiFi is started. Bandwidth never touched. */
    if (esp_wifi_set_ps(WIFI_PS_NONE) != ESP_OK)
        faultlog_add("power_save", "PS_NONE at start FAILED");
    /* v1.6.0: STA inactive 5s backstop only; L3 probes detect death
       in ~1.5s, beacon timeout never gates failover. */
    if (esp_wifi_set_inactive_time(WIFI_IF_STA, 5) != ESP_OK)
        faultlog_add("wifi", "set_inactive_time STA 5s FAILED");
    wifi_mgr_apply_ap_settings(); /* country/TX now that WiFi is up (BW untouched) */
    esp_err_t err = esp_netif_napt_enable(s_ap_netif);
    s_nat_ok = err == ESP_OK;
    s_st.nat_ok = s_nat_ok;
    ESP_LOGI(TAG, "NAPT enable: %s", esp_err_to_name(err));
    if (!s_nat_ok) faultlog_add("nat", "NAT enable FAILED at boot");
    dhcp_dns_update(true);
    if (xTaskCreatePinnedToCore(manager_task, "wifi_mgr", 6144, NULL, 5,
                                NULL, 1) != pdPASS) {
        ESP_LOGE(TAG, "wifi_mgr task create FAILED: AP up, no manager");
        faultlog_add("task", "wifi_mgr task create FAILED");
    }
}
