# ESP32 Repeater v1.6.5 — ESP32-2432S028 (CYD, screen OFF by design)

## v1.6.5 mein kya theek hua
- Software speed tuning sirf (hardware nahi, HT40 bhi nahi):
  buffer rebalance (static RX 16, dynamic 24/24, NAT table 256),
  L2->L3 copy, WiFi extra IRAM, tcpip mailbox 48, IPv6 off,
  mDNS core1. Expected gain 0-20%, board par same-jagah A/B
  speed + Copy Log se hi saboot milega, final nahi.
- OTA se lagao, settings bachengi. Wire-flash recovery hai.

## v1.6.4 mein kya theek hua
- Switch par phone disconnect khatam karne ki koshish: firmware
  ab switch ke baad phone ko khud deauth nahi karta (pehle
  "fresh lease" ke naam par gira deta tha, yehi disconnect tha).
  CSA (channel switch announcement) ~1 second pehle bata deta
  hai, phone channel ke saath chalega. Asli saboot board test:
  Copy Log mein "clients kept on switch" aur post_switch_ms
  wali drop line na aana.
- Feel-tuned dead detection: video/traffic chal raha ho aur
  internet asal mein mar jaye to ~3-4 second mein dusri WiFi
  par shift (immediate action, background mein). Phone
  khamosh/idle ho to 15 second sabr, 1-2 second ka signal fade
  kabhi switch/disconnect nahi karega.
- WiFi association tootna / DHCP dead wala fast path waisa hi.
- Log saaf: har chhote fade par "recovery pass" lines nahi.
- OTA se lagao, settings bachengi. Wire-flash recovery hai.
  Board par test/soak abhi baqi hai, final nahi kaha ja sakta.

## v1.6.2 mein kya theek hua
- Video/buffering ke baad phone khamosh ho to firmware ab usay
  "internet dead" nahi samajhta: board ka net+DNS theek ho to koi
  lease repair / switch nahi hoga (v1.6.1 ka UplinkA<->UplinkB
  ping-pong isi wajah se tha). Asli dead internet par 3 confirm
  probes ke baad khud dusri saved WiFi par shift hoga.
- Heap headroom ~23KB zyada (portal buffers shared), success/
  degraded score ab jhoota degraded nahi dikhayega, wajah
  (degraded_reason) status/diag mein likhi aayegi.
- OTA se lagao, settings bachengi. Wire-flash recovery hai.
  Board par soak abhi baqi hai, final nahi kaha ja sakta.

## v1.6.0 mein kya theek hua
- Sab se bara bug: har ~4 minute re-eval scan HT20/HT40 badal kar AP
  band kar deta tha, phone internet ruk jata tha. Ab clients jude hon
  to scan/bandwidth/opportunistic switch bilkul nahi hoga.
- Internet dead ho to passive traffic + halki probe se ~1.1-1.8s mein
  pata, phir khud repair / dusri saved WiFi par shift. Same channel
  par aam tor par 1.5-2.8s, channel badle to phone ki wajah se 3-8s.
  Millisecond failover ek radio par mumkin nahi.
- DNS dead ho to health jhooti "online" nahi dikhayegi, khud repair
  karega. OTA se lagao, settings bachengi. Wire-flash recovery hai.

## Pehla setup / First setup (5 minute)

1. Ubuntu laptop par board USB se lagao, is folder me terminal kholo:
   `bash flash-ubuntu.sh`
   (Agar "Connecting..." par rukay to BOOT button dabaye rakho jab tak % na aaye.)
2. Flash ke baad board restart karo. LED neeli blink karegi = setup mode.
   Screen band rahegi — ye kharabi nahi, design hai. Sari settings web page se hain.
3. Phone se WiFi **Repeater-Setup-XXXX** join karo.
   Phone "no internet" kahega — ye normal hai, WiFi par raho (mobile data wala option off rakho agar phone khud switch kare).
4. Browser me **192.168.8.1** kholo.
5. Setup page par:
   - Apna ghar ka WiFi scan karke chuno, uska password likho.
   - Apne repeater WiFi ka naam + password banao (8+ characters).
   - Admin password rakho (8+ characters; settings page ke liye, WiFi password se alag).
   Setup page hamesha pehle aayega, login nahi. Agar login page aaye to
   samjho purani setting reh gayi: wire-flash dobara chalao, ye pehle
   poori flash erase karta hai (purana password khatam).
   - Finish dabao.
6. Ab phone se apne naye repeater WiFi ko join karo, phir **192.168.8.1** kholo,
   admin password se login karo. Status page par "Online" aana chahiye.

## Roz ka istemal / Daily use

- Settings page: **192.168.8.1** ya **repeater.local**
- Uplinks tab: aur WiFi add karo (12 tak), "Use now" = abhi ye wala,
  "Pin" = isi par raho, "Auto" = khud behtareen chune.
- WiFi khud badalne par internet ~1-3 second rukta hai — ye is board ki
  hardware had hai (ek hi radio). Video/messages aksar mehsoos nahi hote,
  call/game lamha bhar ruk sakti hai.
- Speed ki asal had: achay signal par 8-15 Mbps, aam ghar me 5-10 Mbps.
  Board ko router aur apne darmiyan rakho jahan signal -50 se -65 dBm ho
  (Status page par Placement guide hai).
- LED: hari sabit = online, peeli blink = WiFi dhoond raha hai / internet nahi,
  neeli blink = setup, laal blink = kharabi, cyan tez = update ho raha hai,
  bijli mat nikalo.

## Agar kuch garbar ho / If something goes wrong

- Page na khulay: repeater WiFi se juray ho? 192.168.8.1 likha? Phone ka
  mobile-data auto-switch off karo.
- Admin password bhool gaye: BOOT button 5 second dabaye rakho, chhoro —
  setup dobara khul jayega, saved WiFi mehfooz rahenge. Ya wire-flash
  dobara chalao (sab erase karke fresh setup).
- Sab kuch reset: BOOT 15 second dabaye rakho (ya System tab > Factory reset).
- Board bilkul jawab na de: yehi wire-flash dobara chalao — ye recovery hai,
  hamesha kaam karti hai.
- Power: acha 5V/2A adapter + chhoti moti cable. Kamzor cable se board
  restart hota rahega (System tab me "brownout" likha aayega).

## Update / OTA

System tab > firmware file chuno > Upload > version/SHA check karo >
confirm par current admin password likho. Settings aur
saved WiFi mehfooz rehte hain. Naya firmware kharab ho to purana khud
wapas aa jata hai. Wire-flash zip hamesha recovery ke liye rakho.

## English summary

Wire-flash with `bash flash-ubuntu.sh`, join `Repeater-Setup-XXXX`,
open `192.168.8.1` (setup wizard always first, never login),
pick your home WiFi, create repeater WiFi + admin password (8+ chars),
finish, rejoin the new WiFi, log in at `192.168.8.1`.
Screen stays off by design; RGB LED shows state. Honest limits:
8–15 Mbps best case, switch pause ~0.6–1.5 s, IPv4 NAT only.
Recovery: BOOT 5 s = password reset (config kept), BOOT 15 s = factory
erase, wire-flash always works.

## v1.1.1 mein kya theek hua / What v1.1.1 fixes

- **Sab se bara bug:** portal ke API handlers register hi nahi ho rahe thay
  (handler slots kam thay), is liye setup/scan page jawab nahi deta tha.
  Ab API pehle register hota hai aur `/health` par `api:true` check hota hai.
- Scan ab khamosh nahi rehta: "Scanning…" dikhega, button band ho jayega,
  result aane par list aayegi, na mile to saaf message aayega.
- Setup page aur scan hamesha khulay hain. Setup **mukammal** karna boot ke
  baad 30 minute tak armed hai; waqt khatam ho jaye to board par **BOOT
  button thora dabao** (10 minute dobara armed), form mehfooz rahega.
- Admin password aur repeater WiFi password **alag** rakho; aam (common)
  password qabool nahi hoga.
- Page na khulay to "Connecting…" screen par retry chalti rahegi — ghalat
  setup/login page nahi aayega.
- Safe mode mein OTA ke liye pehle BOOT button thora dabao, phir update bhejo.
- Ye version compile + host tests se verified hai, **board par abhi proven
  nahi**. Pehle wire-flash karo, setup + scan + ek switch test karo,
  phir 24 ghantay chala kar dekho.

## v1.1.1 mein kya theek hua / What v1.1.1 fixes

- Setup ke baad renamed AP par internet na aana: AP settings ke saath
  ab AP IP + DHCP server + NAT + DNS sab dobara apply hotay hain,
  DHCP gateway (192.168.8.1) wazeh tor par offer hota hai, aur
  default route uplink (STA) par set hota hai.
- Portal ka "only available on the repeater WiFi" error: interface
  gate aur Host whitelist dono khatam. Admin login hi hifazat hai,
  portal ab lock-out nahi karega.
- Serial par diagnostics: `STA online ip=... gw=... dns=... NAT=on`,
  har 10s `diag sta=...`, aur `portal allow client=...`.
- Wire-flash settings erase karta hai: setup dobara karna hoga.
  Board par abhi proven nahi.

## v1.1.2 mein kya theek hua / What v1.1.2 fixes
- Phone ko DNS nahi mil raha tha (DNS = repeater ka apna IP milta tha,
  jahan koi DNS server nahi): portal khulta tha, health Good thi, lekin
  mobile par internet nahi chalta tha. Ab DHCP se gateway + router ka
  DNS sahi milta hai. Portal Status par Diag lines bhi hain.
- Update: portal khul raha ho to System > Firmware update (OTA) se
  ESP32-Repeater-OTA-v1.1.2.bin lagao, settings bachengi. Wire-flash
  sirf recovery hai (settings erase hongi).

## v1.1.3 mein kya theek hua / What v1.1.3 fixes
- OTA upload "not a newer repeater firmware" keh kar reject ho raha tha:
  bin ke andar version sirf "1" likha tha (PROJECT_VER set nahi tha).
  Ab bin mein asal version 1.1.3 hai, purana v1.1.1 bhi qabool karega.
- v1.1.2 wala DNS fix bhi is mein hai; 1.1.2 skip kar dein.
- Update: portal System > Firmware update (OTA) se
  ESP32-Repeater-OTA-v1.1.3.bin lagao, settings bachengi. Wire-flash
  sirf recovery hai (settings erase hongi).


## v1.2.0 mein kya behtar hua / What v1.2.0 improves
- Speed tuning: TX power max legal (20 dBm request, pehle 17 cap tha),
  country PK manual (pehle '01' par atka tha), auto-HT40 (saaf channel +
  strong signal par), WiFi buffers 24->28, power-save OFF, CPU 240MHz.
- Fast failover ~5s, kamzor signal par khud behtar WiFi dhoondta hai
  (phone juda ho tab bhi), BSSID roam.
- Portal: live signal meter, traffic/signal graph, 'konsa WiFi kyun
  chuna', channel advice, QR join, Urdu errors, stale banner.
- Reliability: portal dead 5min -> mehfooz reboot (max 1/6h), brownout
  par TX cap + warning, OTA failed-file dobara reject.
- OTA: portal System -> Firmware update se
  ESP32-Repeater-OTA-v1.2.0.bin lagao, settings bachengi. Wire-flash
  sirf recovery hai, settings urengi.
- Garam/power: max TX + 240MHz sab se zyada power leta hai; mazboot
  5V/2A supply aur hawa-daar jagah rakho. Overclock 240MHz se upar
  nahi kiya: unsupported hai, WiFi timing kharab hoti hai.
