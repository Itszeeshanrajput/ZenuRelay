#!/usr/bin/env python3
"""Static extreme checks: i18n parity, DOM ids, route safety, secrets."""
import re, sys, pathlib
root = pathlib.Path(__file__).resolve().parent.parent
html = (root / "main/portal.html").read_text()
portal = (root / "main/portal.c").read_text()
wifi = (root / "main/wifi_mgr.c").read_text()
main = (root / "main/main.c").read_text()
fails = []
warns = []
def check(cond, name):
    print(("PASS " if cond else "FAIL ") + name)
    if not cond: fails.append(name)
def warn(cond, name):
    # Report-only: v1.2.0 feature whose exact symbol/field name is not
    # pinned yet (parallel main/* edits). WARN != pass; a human/coordinator
    # must confirm the feature landed under some name before release.
    print(("PASS " if cond else "WARN ") + name)
    if not cond: warns.append(name)
app_h = (root / "main/app.h").read_text()
logic_c = (root / "main/logic.c").read_text()

# i18n key parity en vs ur
def keys(block):
    return set(re.findall(r'(?:^|[,{])\s*(\w+):"', block, re.M))
en = html.split("en:{",1)[1].split("\nur:{",1)[0]
ur = html.split("\nur:{",1)[1].split("}};",1)[0]
check(keys(en) == keys(ur), f"i18n en/ur key parity ({len(keys(en))} keys, diff={keys(en)^keys(ur)})")
# every data-i key exists in en
used = set(re.findall(r'data-i="(\w+)"', html))
check(used <= keys(en), f"all data-i keys defined (missing={used-keys(en)})")
# every getElementById target exists
ids = set(re.findall(r'id="([\w-]+)"', html))
refs = set(re.findall(r'getElementById\("([\w-]+)"\)', html))
check(refs <= ids, f"all JS element ids exist (missing={refs-ids})")
# tabs match nav
tabs = set(re.findall(r'data-tab="(\w+)"', html))
check(tabs == {"home","wifi","settings"}, "3 portal tabs")
# no external assets (offline portal)
check(not re.search(r'(src|href)="https?://', html), "no external CDN/assets")
# version shown
check('id="ver"' in html, "version in top bar")
# XSS: ssid/host escaped in lists
check("esc(name)" in html and "esc(c.host" in html, "SSID/hostname escaped in JS")
# firmware: display never initialised
check("PIN_BACKLIGHT" in main and "gpio_set_level(PIN_BACKLIGHT, 0)" in main, "backlight held off")
code = re.sub(r'/\*.*?\*/', '', (main+wifi+portal), flags=re.S)
check(not re.search(r'ili9341|st7789|lvgl|esp_lcd|touch_pad', code.lower()), "no display/touch code")
# DNS: no DNS server/hijack code, upstream pass-through present
check("dhcp_dns_update" in wifi and "DHCPS_OFFER" not in wifi.replace("DHCPS_OFFER_DNS or suppress",""), "upstream DNS pass-through")
check("dns_server" not in (wifi+portal).lower().replace("no dns server",""), "no own DNS server")
# auth/CSRF present
check("X-CSRF-Token" in portal and "check_csrf" in portal, "CSRF enforced")
check("SameSite=Strict" in portal and "HttpOnly" in portal, "session cookie flags")
# secrets never in API: password fields not serialised
check('"password":' not in portal.split("api_uplinks_get")[1].split("api_uplink_add")[0], "uplink passwords not in API")
# OTA safety
check("esp_ota_end" in portal and "esp_ota_abort" in portal, "OTA validate+abort paths")
check("mark_app_valid" in main and "rollback" in main, "OTA mark-valid/rollback")
# watchdogs/brownout not disabled in sdkconfig.defaults
sdk = (root / "sdkconfig.defaults").read_text()
check("CONFIG_ESP_BROWNOUT_DET=y" in sdk, "brownout detector on")
check("CONFIG_ESP_TASK_WDT_PANIC=y" in sdk, "task watchdog panic on")
check("CONFIG_ESP_WIFI_WPA3_COMPATIBLE_SUPPORT=n" in sdk, "WPA3-compat regression workaround")
check("CONFIG_BT_ENABLED=n" in sdk, "Bluetooth off")
# partition fits 4MB
parts = []
for line in (root / "partitions.csv").read_text().splitlines():
    if line.strip() and not line.startswith("#"):
        f = [x.strip() for x in line.split(",")]
        parts.append((f[0], int(f[3], 16), int(f[4], 16)))
end = max(o + s for _, o, s in parts)
check(end <= 0x400000, f"partitions fit 4MB (end {hex(end)})")
ota = [s for n, o, s in parts if n.startswith("ota_")]
check(len(ota) == 2 and ota[0] == ota[1], "dual equal OTA slots")
# app binary fits slot
app = root / "build/esp32_repeater.bin"
if app.exists():
    check(app.stat().st_size < ota[0] * 0.85, f"app {app.stat().st_size}B < 85% of slot {ota[0]}B")
# audit regression checks
check("config_factory_erase(false)" in main and "BOOT held 15s" in main, "BOOT 15s factory erase not inverted")
check("portal_setup_window_open" in portal and "ALWAYS open" in portal, "setup always open while unconfigured v1.0.3")
check('catch(function(){show("login")})' not in html and "bootSession" in html, "session failure never shows login v1.0.3")
check("logic_setup_complete" in open(root/"main/config.c").read(), "inconsistent config reopens setup v1.0.3")
check("erase_flash" in (root/"package/flash-ubuntu.sh").read_text(), "wire flash erases old config v1.0.3")
check("BOOT held" in main and "BOOT pressed" in main, "BOOT press/hold serial log v1.0.3")
check("logic_portal_allowed" not in portal and "portal is only available" not in portal, "v1.2.0 portal gate fully removed")
check("CONFIG_CJSON_NESTING_LIMIT=32" in sdk, "cJSON nesting limit")
check("logic_version_at_least" in portal and "esp32_repeater" in portal, "OTA project/version gate")
check("s_ota_partition" in portal, "OTA partition pinned")
check("mutation_headers_ok" in portal, "mutation origin/host/custom-header check")

# ---- v1.1.0 brutal audit ----
config_c = (root/"main/config.c").read_text()
check('FW_VERSION "1.6.5"' in app_h
      and 'PROJECT_VER "1.6.5"' in (root/"CMakeLists.txt").read_text()
      and (root/"version.txt").read_text().strip() == "1.6.5",
      "v1.6.5 version synced FW_VERSION+PROJECT_VER+version.txt (OTA desc)")
check("cfg.max_uri_handlers = 20" in portal, "P0 max_uri_handlers 20 (was default 8, 13 handlers)")
check(portal.index('"/api/*"') < portal.index('httpd_uri_t root'), "P0 API handlers registered first")
check(portal.count("httpd_register_uri_handler") >= 4 and "handlers registered=%d/13" in portal
      and "api_ok" in portal, "P0 every registration checked/logged, health api ok")
check("esp_err_t r = send_err" not in portal and "NO eager 404" in portal,
      "P0 single response, no eager 404 double-send")
check("static app_config_t s_scratch" in config_c and "static app_config_t s_candidate" in config_c
      and "app_config_t a, b" not in config_c and "app_config_t tmp" not in config_c,
      "P0 config static scratch, no stack struct copies")
check("config_crc" in config_c and "logic_crc32_update" in config_c, "P0 CRC two segments")
check("AbortController" in html and "session_expired" in html and "invalid_response" in html,
      "P0 api timeout/401-relogin/invalid-JSON")
check("runScan" in html and "scan_timeout" in html and "scan_empty" in html
      and "btn.disabled=" in html and "pollGen" in html,
      "P0 scan progress/disable/poll/timeout/empty")
check("catch(function(){})" not in html, "P0 no silent JS catches")
check("SCAN_COALESCED" in wifi and "send_json(req, 202" in portal and "429" in portal
      and "409" in portal and "scan_start failed" in wifi,
      "P0 scan coalesce 202/409/429 + log scan_start error")
check("8000" in wifi and "scan watchdog" in wifi, "P0 8s scan watchdog")
check("own AP is not an uplink" in wifi and "(hidden)" in wifi and "generation" in wifi,
      "P0 scan sort/dedupe/filter own AP/hidden/state/generation")
check('view-connecting' in html and "j.setup===true" in html and 'id="ver">1.6.5' in html,
      "P0 boot failure connecting state, setup only explicit, version placeholder")
check("lease_min = 120" in wifi and "lease_s = 1800" not in wifi,
      "HIGH DHCP lease 120 minutes (gentle renewals) not 1800")
check("logic_dns_effective" in wifi and "s_dhcp_offer_applied" in wifi
      and "s_dns_recheck_ms" in wifi,
      "HIGH backup=main/gateway-fallback DNS never-none + recheck (v1.5.2)")
check("s_connected_no_ip_since_ms" in wifi and "early_terminal" in wifi
      and "s_last_disconnect_reason = 0" in wifi, "HIGH no-IP + terminal fast + reason cleared")
check("60000" in wifi and "auth_ok" in wifi and "unpinned_retry" in wifi
      and "scan-stop before connect" in wifi, "HIGH BSSID fresh60/authmode/unpinned/scan-stop")
check("nat_reset" in wifi and "ladder repair" in wifi and "STA IP changed" in wifi, "v1.6.4 NAT kept on switch, flush only ladder/AP-IP")
check("logic_country_supported" in portal and "never reset it via set_country_code" in wifi
      and "logic_clamp_int(tx, 2, 20)" in portal and ": 80;" in wifi,
      "country cached, never reset per scan, TX max 20dBm request")
check("Ghost uplink" in wifi and "3600000" in wifi and "ping_pong" in wifi
      and "Single enabled uplink" in wifi, "HIGH ghost/temp-pin60/ping-pong/single-cooldown")
check("RELEASE button to reboot" in main and "boot_pressed_debounced" in main
      and "brownout" in main.lower() and "Supervisor EARLY" in main
      and "/api/session" in main and "15000" in main,
      "HIGH BOOT release/debounce/counter/supervisor-early/probe-session-15s")
check("portal_arm_setup_30min" in portal and "setup not armed" in portal
      and "s_global_guard" in portal and "guard_decay" in portal
      and "portal_clear_login_guard" in main, "HIGH setup armed + global guard decay/BOOT clear")
check("setup not complete: finish setup first" in portal
      and "memset(s_sessions" in portal and "different from repeater WiFi password" in portal
      and "logic_common_password" in portal, "HIGH login unconfigured/sessions cleared/admin!=AP/common")
check("unblock" in portal and "cannot block this device" in portal
      and "sha256" in portal.split("confirm-reboot")[1][:900],
      "HIGH unblock route, refuse own MAC, OTA confirm echoes sha256")
check("config_candidate_commit" in portal and "schedule_ap_apply" in portal
      and "erased" in portal and "faultlog_suppress_persist" in portal
      and "uplink_count" in portal and "imported" in portal,
      "HIGH candidate rollback/response-before-AP/factory verified/export-import counts")
check("CONFIG_ESPTOOLPY_FLASHMODE_DIO=y" in sdk and "CONFIG_ESPTOOLPY_FLASHFREQ_40M=y" in sdk
      and "CONFIG_XTAL_FREQ_40=y" in sdk and "CONFIG_PM_ENABLE=n" in sdk
      and "CONFIG_ESP_WIFI_STA_DISCONNECTED_PM_ENABLE=n" in sdk
      and "CONFIG_ESP_COREDUMP_DATA_FORMAT_ELF=y" not in sdk
      and "CONFIG_LWIP_MAX_LISTENING_TCP=2" in sdk
      and "CONFIG_LWIP_MAX_UDP_PCBS=8" in sdk and "CONFIG_LWIP_MAX_RAW_PCBS=4" in sdk,
      "HIGH sdkconfig DIO40/XTAL40/PM off/dead coredump/lwip pcbs")
check(portal.index("s_upload_busy = true") < portal.index("esp_ota_begin(part")
      and "Stall detection" in portal and "received <" not in portal,
      "HIGH OTA busy before begin, stall not rate floor")
check("s_reboot_scheduled" in portal and "s_ant_running = true" in wifi
      and "already running" in portal, "HIGH antenna/reboot single-shot checked")
# v1.1.1: no portal interface gate / host whitelist lockout
check("interface gate REMOVED" in (root/"main/logic.c").read_text(), "v1.1.1 portal gate removed")
check("Host whitelist removed" in portal, "v1.1.1 host whitelist removed")
check("wifi_mgr_reapply_ap_network" in wifi and "wifi_mgr_reapply_ap_network" in portal, "v1.1.1 AP/DHCP/NAT reapply after setup")
check("esp_netif_set_default_netif(s_sta_netif)" in wifi, "v1.1.1 default route = STA uplink")
check("ESP_NETIF_ROUTER_SOLICITATION_ADDRESS" in wifi, "v1.1.1 DHCP gateway offer explicit")
check("STA online ip=" in wifi and "fault %s->%s" in wifi, "serial diagnostics fault transitions")

# v1.1.2: DHCP offer options ONLY in dhcps-stopped window (root cause:
# OP_SET while started fails, phones got DNS=AP IP, no internet by name).
# NOTE: these checks previously sat AFTER sys.exit() and never ran.
check("dhcps_options_apply_stopped" in wifi, "v1.1.2 dhcp options stopped-window helper")
try:
    _ap = wifi.split("static void ap_ip_apply")[1].split("\n}")[0]
    check(_ap.index("esp_netif_dhcps_stop") < _ap.index("dhcps_options_apply_stopped")
          < _ap.index("esp_netif_dhcps_start"), "v1.1.2 options between dhcps stop/start")
except (IndexError, ValueError):
    check(False, "v1.1.2 options between dhcps stop/start (ap_ip_apply not found)")
try:
    _dns = wifi.split("static void dhcp_dns_update")[1].split("\nstatic void ap_ip_apply")[0]
    check("ESP_NETIF_DOMAIN_NAME_SERVER" not in _dns, "v1.1.2 no dhcps_option while running in dns update")
except IndexError:
    check(False, "v1.1.2 no dhcps_option while running (dhcp_dns_update not found)")
check("dhcp_offer_ok" in wifi and "last_lease_ip" in wifi, "v1.1.2 diag fields in wifi_mgr")

# ---- v1.2.0 (RESEARCH-v2 top-10) ----
# Hard invariants: exact names/values are known, failure = release blocker.
check("CONFIG_ESP_WIFI_DYNAMIC_RX_BUFFER_NUM=24" in sdk
      and "CONFIG_ESP_WIFI_DYNAMIC_TX_BUFFER_NUM=24" in sdk,
      "v1.6.5 WiFi dynamic buffers 24/24 cap (sdkconfig.defaults)")
check("portal is only available on the repeater WiFi" not in portal,
      "v1.2.0 no portal gate string in portal.c (v1.1.1 lockout must not return)")
check("upstream router DNS direct" in wifi and "dhcp_dns_update" in wifi
      and "OFFER_DNS" in wifi,
      "v1.2.0 upstream router DNS direct to clients, no own DNS")
check("logic_portal_allowed" in logic_c and "interface gate REMOVED" in logic_c,
      "v1.2.0 portal gate stays removed in logic.c")
# Report-only: feature required by RESEARCH-v2 but symbol/field name not
# pinned while parallel agents edit main/*. Broad patterns; WARN must be
# eyeballed before release, it is not a pass.
warn("bandwidth_mhz" in app_h and "bandwidth_mhz" in portal,
     "v1.2.0 bandwidth_mhz in app.h+portal.c (live meter HT20/HT40)")
warn("why_reason" in html and "why_reason" in portal,
     "v1.2.0 why_reason in portal.html+portal.c (which uplink and why)")
warn(bool(re.search(r"grace[^\n]{0,60}\b3000\b|\b3000\b[^\n]{0,60}grace", wifi, re.I))
     or bool(re.search(r"(DISCONNECT|FAILOVER|GRACE)[A-Z_]*\s*(=|_MS)?\s*3000", wifi)),
     "v1.2.0 failover disconnect grace 15s->3s (3000 near grace in wifi_mgr.c)")
warn(not re.search(r"s_disconnected_since_ms\s*>\s*15000", wifi),
     "v1.2.0 old 15s disconnect grace gone at s_disconnected_since_ms")
check("WIFI_BW40" not in wifi and wifi.count("esp_wifi_set_bandwidth") == 2
     and "HT20 permanent pre-start" in wifi,
     "v1.6.1 HT20 permanent pre-start, no HT40/runtime BW")
warn(bool(re.search(r"degraded|score\s*<\s*75|rssi\s*<\s*-75", wifi, re.I)),
     "v1.2.0 degraded-uplink trigger (score<75 or RSSI<-75)")
warn(bool(re.search(r"congestion|overlap", wifi, re.I)),
     "v1.2.0 weighted congestion scoring present in wifi_mgr.c")
warn(bool(re.search(r"phy|802\.11n|link.{0,20}HT", html + portal, re.I))
     and "bandwidth_mhz" in portal,
     "v1.2.0 portal live meter shows phy/bandwidth/channel")


# v1.4.1 Copy Log restart: stack/streaming invariants
check("cfg.stack_size = 16384" in portal, "httpd stack 16384 (diag overflow fix)")
diag = portal.split("static esp_err_t api_diag")[1].split("static esp_err_t api_session")[0]
check("malloc(16384)" not in diag and "cJSON_Parse" not in diag, "diag: no 16KB malloc / cJSON re-parse")
check("httpd_resp_send_chunk" in portal and "faultlog_text_stream" in portal, "diag streaming chunked")
check("s_diag_busy" in portal, "supervisor exempt during diag")
check("%.2f" not in diag, "diag: no float printf")
# v1.5.4 pins
check("logic_brownout_cap_qdbm" in wifi and "logic_brownout_cap_qdbm" in main, "v1.5.4 brownout ladder both paths")
check("WIFI_EVENT_AP_STADISCONNECTED" in wifi and '"drop"' in wifi, "v1.5.4 drop forensics")
check("esp_wifi_set_inactive_time(WIFI_IF_STA, 5)" in wifi, "v1.6.0 STA inactive 5s backstop")
check("budget_ok()" in wifi and "logic_switch_budget_ok" in logic_c, "v1.5.4 switch budget")
check("s_cache_bssid" in wifi, "v1.5.4 cached BSSID reconnect")
check("IP_NAPT_TIMEOUT_MS_UDP=120000" in (root/"main/CMakeLists.txt").read_text(), "v1.5.4 UDP NAT 120s")
check("uxTaskGetStackHighWaterMark" in portal and 'id="verdict"' in html, "v1.5.4 diag HWM + home verdict")
check(html.count('id="diagBtn"') == 1, "copy log one small button only")

check("CONFIG_ESP_WIFI_TX_BA_WIN=16" in sdk, "v1.5.4 BA16 restored")

check("logic_clearly_better" in wifi and "clearly_better_uplink" in wifi
      and "boot_reeval" in wifi and "boot_pick" in wifi,
      "v1.5.4 clearly-better + boot re-eval/pick log")
check("logic_rank_better" in wifi and "last_rssi >= -88" in wifi,
      "v1.5.4 boot rank + last-rssi scan-miss fallback")
# v1.5.4 periodic weak re-eval + 6dB trial/rollback + decision log
check("logic_reeval_interval_s" in wifi and "logic_reeval_interval_s" in logic_c
      and "s_last_reeval_scan_ms" in wifi and "s_reeval_pending" in wifi,
      "v1.6.1 weak re-eval logic (scan gated no-clients/recent)")
check("logic_trial_decision" in wifi and "reeval_trial_4db" in wifi
      and "reeval_trial_rollback" in wifi and "logic_trial_worse" in wifi
      and "s_trial_cooldown_until" in wifi,
      "v1.5.4 +6dB trial, rollback-if-worse, trial cooldown")
check('faultlog_add("reeval"' in wifi and "reeval_log" in wifi
      and "stay-dwell" in wifi and "stay-budget" in wifi
      and "defer-traffic" in wifi,
      "v1.5.4 every re-eval decision in fault/copy log with reason")

check("logic_weaker_blocked" in wifi and "switch_decision" in wifi
      and "confirm 1/2" in wifi, "v1.6.0 weaker-switch gate + confirm + log")
check("client_path_check" in wifi and "client_path_dead" in wifi
      and "logic_client_path_decision" in logic_c,
      "v1.6.0 client-path watchdog repair+escape")
check("esp_wifi_get_channel" in wifi and "RTC_NOINIT_ATTR" in
      (root/"main/faultlog.c").read_text(),
      "v1.6.0 truthful AP channel + reset history NOINIT")
check("trial_begin(best, cur" in wifi, "v1.6.0 every opportunistic switch trialled")

# ---- v1.6.0 non-disruptive + fast failover pins ----
check("apply_bandwidth_auto" not in wifi
      and 'apply_bandwidth_auto("got_ip")' not in wifi,
      "v1.6.1 bandwidth function/bypass removed entirely")
check("logic_scan_allowed" in wifi and "SCAN_BUSY_CLIENTS" in wifi
      and "SCAN_BUSY_CLIENTS" in portal
      and "s_last_client_seen_ms" in wifi
      and "esp_wifi_ap_get_sta_list(&live)" in wifi,
      "v1.6.1 scan gate clients+5min+live recheck+busy")
check("probe_bundle" in wifi and "s_confirm_at_ms = now + 500" in wifi
      and "logic_stall_decision" in wifi and "s_stall_latched" in wifi
      and "s_stall_cooldown_until_ms" in wifi
      and "logic_probe_interval_ms" in wifi
      and "LOGIC_PROBE_INCONCLUSIVE" in wifi
      and "logic_confirm_cleared" in wifi,
      "v1.6.1 stall latch/cooldown + cadence/socket/confirm2")
check("recovery_ladder" in wifi and "logic_ladder_next" in wifi
      and "pick_escape_candidate" in wifi
      and "same-channel decisive bonus" in wifi,
      "v1.6.0 ladder + best-other same-channel escape, cache-only")
check("CONFIG_LWIP_DHCP_DOES_NOT_CHECK_OFFERED_IP=y" in sdk,
      "v1.6.0 DHCP ARP check off (1-2s/lease saved)")
check("adopt_dns_offer" in wifi and "confirm_alt_dns" in wifi
      and "ladder1_alt_dns" in wifi and "etharp_gratuitous" in wifi
      and "STA IP changed" in wifi and "epoch_bump" in wifi,
      "v1.6.4 alt-DNS adopt+refresh, epoch, NAT kept on IP change")
check("logic_captive_expired" in wifi and "captive verdict expired" in wifi,
      "v1.6.0 captive expiry, never stuck forever")
check("lwip_stats.ip.fw" in wifi and "logic_counter_delta_u16" in wifi
      and "NAT-forwarded PACKETS" in wifi,
      "v1.6.0 forwarded-packet counters correct units/wrap")
check("fault_class" in portal and "ladder_stage" in portal
      and "detect_ms" in portal and "fw_pps" in portal,
      "v1.6.0 copy log fault/ladder/fw/split timing")
check("CONFIG_ESP_WIFI_11R_SUPPORT=y" not in sdk
      and "CONFIG_ESP_WIFI_11KV_SUPPORT=y" not in sdk,
      "v1.6.0 no 802.11r/k/v (multi-ISP: no benefit)")

check("logic_client_path_ok" in wifi and "link_pps" not in portal
      and "throughput_est_kbps" in portal,
      "v1.6.1 truthful client_path_ok, link_pps gone, est labelled")
check("s_dns_override" in wifi and "no AP-IP poison" in wifi
      and "KEEP last known resolver" in wifi,
      "v1.6.1 DNS override latch + keep-last + no poison")
check(":2000):3000" in html,
      "v1.6.1 status poll 2s")
check('#define FW_VERSION "1.6.5"' in app_h and "1.6.5" in html,
      "v1.6.5 version bump")
# ---- v1.6.2 conservative logic pins ----
check("logic_stall_decision(&stall_in)" in wifi
      and ".board_net_ok = s_last_net_ok" in wifi
      and ".board_dns_ok = s_last_dns_ok" in wifi
      and "advisory-no-repair" in wifi
      and "s_stall_latched_ms" in wifi,
      "v1.6.2 stall pure decision called with board health flags")
check("cp_bad && bundle_ok" not in wifi
      and ".client_path_bad = cp_bad," in wifi
      and "client_path_dead uncorroborated+healthy: ladder reset" in wifi,
      "v1.6.2 healthy probes cannot create client_path fault + ladder defense")
check("cap_backoff_no_skip" in wifi
      and "logic_ladder_cap_blocks(s_fault)" in wifi
      and "skip to next stage" not in wifi,
      "v1.6.2 ladder cap backoff stage7, never skip toward switch")
check("pick_escape_candidate_ex(cur," in wifi
      and "logic_fault_fast_escape(s_fault)" in wifi
      and "int passes = ignore_cooldown ? 3 : 1" in wifi,
      "v1.6.4 escape 3 passes, cooldown-ignore only fast-escape")
check("s_portal_scratch[8192]" in portal
      and "static char buf[5600]" not in portal
      and "static char buf[6144]" not in portal
      and "static char buf[8192]" not in portal
      and "static char buf[4096]" not in portal
      and "static char buf[2048]" not in portal
      and "static char buf[1024]" not in portal
      and "rst_hist[900]" in portal and "s_diag_buf" in portal,
      "v1.6.2 one shared 8192 portal scratch, live buffers separate")
check("CONFIG_LWIP_IPV4_NAPT_PORTMAP=n" in sdk
      and "CONFIG_ESP_WIFI_TX_BA_WIN=16" in sdk,
      "v1.6.2 PORTMAP off, BA not cut")
check("(HT20 permanent)" not in wifi
      and "degraded_reason" in wifi and "degraded_reason" in portal
      and "logic_degraded_eval" in wifi,
      "v1.6.2 HT20 suffix gone, degraded_reason named")
check("verdict == LOGIC_PROBE_OK" in wifi
      and "s_dead_episode_counted" in wifi
      and "record_dead" in wifi and "steady_time" in wifi
      and "logic_hist_probe(&s_hist[cur], bundle_ok" not in wifi,
      "v1.6.2 EWMA verdict/steady/dead-once, no throttle bypass")
check("heap_min_context" in portal and "heap_min_fw_pps" in wifi
      and "heap %u->%u" in wifi,
      "v1.6.2 heap-min context diag + nat_reset heap log")
check("1.6.5" in (root/"package.sh").read_text()
      and "../FIX-v1.6.5.md" in (root/"package.sh").read_text()
      and "../../FIX-v1.5.2.md" not in (root/"package.sh").read_text()
      and "v1.6.5" in (root/"package/README.md").read_text()
      and "v1.6.5" in (root/"package/flash-ubuntu.sh").read_text(),
      "v1.6.5 package.sh/README/flash synced, FIX list path fixed")
# ---- v1.6.3 dead-declaration debounce pins ----
check("logic_dead_declare_streak" in wifi
      and "logic_dead_confirm_spacing_ms" in wifi
      and "dead_spacing_gate" in wifi
      and "logic_dead_declared(s_probe_fail_streak" in wifi,
      "v1.6.3 feel-tuned dead declare 3 busy / 5 light / 7 idle")
check("ap.ap.csa_count = 5" in wifi
      and "cur_ap.ap.csa_count == 5" in wifi
      and "clients kept on switch (CSA, no deauth)" in wifi
      and "g_cfg.refresh_clients_on_switch" in wifi
      and "fresh lease on new path" not in wifi
      and "post_switch_ms" in wifi,
      "v1.6.4 CSA csa_count=5 both sites, no unconditional switch deauth")
check("bool declared_dead = logic_fault_is_dead(s_fault)" in wifi
      and "logic_recovery_log_allowed(declared_dead)" in wifi,
      "v1.6.3 recovery logs only after declared dead fault")
# ---- v1.6.4 cached lease + bounded escape pins ----
check("logic_lease_cache_usable" in wifi
      and "cached lease optimistic" in wifi
      and "cached lease unvalidated: fallback DORA" in wifi
      and "cached lease renewal DORA" in wifi
      and "esp_netif_dhcpc_stop(s_sta_netif)" in wifi,
      "v1.6.4 optimistic cached lease + validate/fallback/renewal")
check("logic_escape_candidate_allowed" in wifi
      and "s_dhcp_dead_until" in wifi
      and "s_last_good_idx" in wifi
      and "logic_escape_bound_exceeded" in wifi,
      "v1.6.4 hopeless skip + dhcp-dead cooldown + last-good bound")
check("NAT kept, clients kept" in wifi
      and 'nat_reset("STA IP changed")' not in wifi,
      "v1.6.4 NAPT table kept across switch (no flush)")
# ---- v1.6.5 software tuning pins ----
check("CONFIG_ESP_WIFI_STATIC_RX_BUFFER_NUM=16" in sdk
      and "CONFIG_ESP_WIFI_DYNAMIC_RX_BUFFER_NUM=24" in sdk
      and "CONFIG_ESP_WIFI_DYNAMIC_TX_BUFFER_NUM=24" in sdk
      and "CONFIG_ESP_WIFI_RX_BA_WIN=16" in sdk,
      "v1.6.5 buffer rebalance static16 dynamic24 BA16")
check("IP_NAPT_MAX=256" in (root/"main/CMakeLists.txt").read_text()
      and "table=256" in portal,
      "v1.6.5 NAT table 256 compile def + diag truthful")
check("CONFIG_LWIP_L2_TO_L3_COPY=y" in sdk
      and "CONFIG_ESP_WIFI_EXTRA_IRAM_OPT=y" in sdk
      and "CONFIG_LWIP_TCPIP_RECVMBOX_SIZE=48" in sdk
      and "CONFIG_LWIP_IPV6=n" in sdk
      and "CONFIG_MDNS_TASK_AFFINITY_CPU1=y" in sdk
      and "CONFIG_LWIP_STATS=y" in sdk,
      "v1.6.5 L2L3/IRAM/mbox48/IPv6off/mDNS-core1, STATS kept for nat_active")
print(f"\n{'ALL PASS' if not fails else 'FAILURES: '+str(fails)}")
if warns:
    print(f"WARNINGS (report-only, confirm before release): {warns}")
sys.exit(1 if fails else 0)
