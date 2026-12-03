# config, change the wifi ssid and password when changing routers and networks

WIFI_SSID = "WIFI SSID HERE"
WIFI_PASSWORD = "YOUR WIFI PASSWORD HERE"

SERVER_URL =  "YOUR HTTP HERE"
DEVICE_KEY = "test-device-key-123456"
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

