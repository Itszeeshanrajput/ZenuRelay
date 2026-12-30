#!/usr/bin/env bash
# ESP32 Repeater v1.6.5 — wire flash (Ubuntu)
# Board ko USB se lagao, phir:  bash flash-ubuntu.sh
# DEFAULT: pehle poori flash erase (purana admin password/config khatam),
# phir fresh firmware. Settings bachani hon to: bash flash-ubuntu.sh --keep-settings
set -e
cd "$(dirname "$0")"
BIN=$(ls ESP32-Repeater-v*-merged.bin 2>/dev/null | head -1)
if [ -z "$BIN" ] || [ ! -f "$BIN" ]; then echo "ERROR: merged bin nahi mila / not found"; exit 1; fi
echo "Bin: $BIN"

# esptool dhoondo / find esptool
ESPTOOL=""
if command -v esptool.py >/dev/null 2>&1; then ESPTOOL="esptool.py";
elif command -v esptool >/dev/null 2>&1; then ESPTOOL="esptool";
elif python3 -c "import esptool" 2>/dev/null; then ESPTOOL="python3 -m esptool";
else
  echo "esptool install kar raha hoon / installing esptool..."
  python3 -m pip install --user esptool
  ESPTOOL="python3 -m esptool"
fi

# port khud dhoondo / auto-detect port
PORT=""
for p in /dev/ttyUSB0 /dev/ttyUSB1 /dev/ttyACM0 /dev/ttyACM1; do
  if [ -e "$p" ]; then PORT="$p"; break; fi
done
if [ -z "$PORT" ]; then
  echo "ERROR: Board ka port nahi mila. USB cable check karo, board lagao, phir dobara chalao."
  echo "ERROR: No board port found. Check USB cable and retry."
  ls /dev/ttyUSB* /dev/ttyACM* 2>/dev/null || true
  exit 1
fi
echo "Port: $PORT"
if [ "$1" != "--keep-settings" ]; then
  echo "Purani settings/password erase ho rahe hain / Erasing old config..."
  $ESPTOOL --chip esp32 --port "$PORT" erase_flash
fi
echo "Flash ho raha hai... cable mat nikalo / Flashing... do not unplug"
echo "Agar 'Connecting...' par ruk jaye to BOOT button dabaye rakho jab tak % na aaye."
echo "If stuck on 'Connecting...', hold BOOT until percentages appear."
$ESPTOOL --chip esp32 --port "$PORT" --baud 460800 write_flash 0x0 "$BIN"
echo ""
echo "HO GAYA / DONE. Board restart karo (USB nikaal kar dobara lagao ya RST dabao)."
echo "Phir phone se WiFi 'Repeater-Setup-XXXX' join karo aur browser me 192.168.8.1 kholo. SETUP page aayega, login nahi."
echo "Then join WiFi 'Repeater-Setup-XXXX' and open 192.168.8.1 in browser."
