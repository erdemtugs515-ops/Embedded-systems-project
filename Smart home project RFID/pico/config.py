# config.py - (note to self: remember to move config and main to pico, REMEMBER THIS!!!)

WIFI_SSID = "your-wifi-name"
WIFI_PASSWORD = "your-wifi-password"

SERVER_URL = "http://192.168.1.50:5000"
DEVICE_KEY = "paste-the-device-key-here"
READER_ID = "pico-1"

PIN_SCK, PIN_MOSI, PIN_MISO, PIN_CS, PIN_RST = 18, 19, 16, 17, 20
PIN_GREEN, PIN_RED, PIN_BLUE, PIN_BUZZER = 10, 11, 12, 13

PIN_RELAY = None
PIN_DOOR = None
BLOCK = 4
SECTOR_KEY = [0xFF] * 6
UNLOCK_MS = 3000
POLL_MS = 2000
COOLDOWN_MS = 2500

USE_WDT = False
AUTO_RESET_ON_CRASH = False
