#Erdemtugs Odsuren-2026 LAB
import time
import machine
import network
import ubinascii
import ujson as json
from machine import Pin

try:
    import urequests as requests
except ImportError:
    import requests

import config
from mfrc522 import MFRC522


def hexs(b):
    return ubinascii.hexlify(bytes(b)).decode()


def api(method, path, body=None):
    headers = {
        "X-Device-Key": config.DEVICE_KEY,
        "Content-Type": "application/json"
    }

    r = None

    try:
        if method == "GET":
            r = requests.get(config.SERVER_URL + path, headers=headers)
        else:
            r = requests.post(
                config.SERVER_URL + path,
                data=json.dumps(body or {}),
                headers=headers
            )

        return r.status_code, r.json()

    except Exception as e:
        print("API error", path, e)
        return None, None

    finally:
        if r:
            r.close()


class Feedback:
    def __init__(self):
        self.g = Pin(config.PIN_GREEN, Pin.OUT)
        self.r = Pin(config.PIN_RED, Pin.OUT)
        self.b = Pin(config.PIN_BLUE, Pin.OUT)
        self.bz = Pin(config.PIN_BUZZER, Pin.OUT)
        self.off()

    def off(self):
        self.g.value(0)
        self.r.value(0)
        self.b.value(0)
        self.bz.value(0)

    def beep(self, ms):
        self.bz.value(1)
        time.sleep_ms(ms)
        self.bz.value(0)

    def granted(self):
        self.off()
        self.g.value(1)
        self.beep(80)
        time.sleep_ms(80)
        self.beep(80)
        time.sleep_ms(900)
        self.off()

    def denied(self):
        self.off()
        self.r.value(1)
        self.beep(600)
        time.sleep_ms(400)
        self.off()

    def alert(self):
        self.off()
        for _ in range(6):
            self.r.value(1)
            self.beep(70)
            self.r.value(0)
            time.sleep_ms(70)

    def lockout(self):
        self.off()
        self.r.value(1)
        self.beep(250)
        time.sleep_ms(120)
        self.beep(250)
        time.sleep_ms(600)
        self.off()

    def error(self):
        for _ in range(2):
            self.r.value(1)
            self.b.value(1)
            self.beep(150)
            self.off()
            time.sleep_ms(150)

    def blip(self):
        self.b.value(1)
        time.sleep_ms(15)
        self.b.value(0)

    def show(self, ui):
        if ui == "ok":
            self.granted()
        elif ui == "alert":
            self.alert()
        elif ui == "lockout":
            self.lockout()
        else:
            self.denied()


class Reader:
    def __init__(self):
        self.rdr = MFRC522(
            config.PIN_SCK,
            config.PIN_MOSI,
            config.PIN_MISO,
            config.PIN_RST,
            config.PIN_CS
        )

    def poll(self):
        stat, _ = self.rdr.request(self.rdr.REQIDL)

        if stat != self.rdr.OK:
            return None

        stat, raw = self.rdr.anticoll(self.rdr.PICC_ANTICOLL1)

        return raw if stat == self.rdr.OK else None

    def open(self, raw):
        stat, uid = self.rdr.SelectTag(raw[:4])

        if stat != self.rdr.OK:
            return False

        return self.rdr.auth(
            self.rdr.AUTHENT1A,
            config.BLOCK,
            config.SECTOR_KEY,
            uid
        ) == self.rdr.OK

    def read(self):
        stat, data = self.rdr.read(config.BLOCK)

        if stat != self.rdr.OK:
            return None

        return bytes(data)

    def write(self, data16):
        return self.rdr.write(config.BLOCK, list(data16)) == self.rdr.OK

    def close(self):
        self.rdr.stop_crypto1()


class Node:
    def __init__(self):
        self.fb = Feedback()
        self.rdr = Reader()

        self.relay = (
            Pin(config.PIN_RELAY, Pin.OUT, value=0)
            if config.PIN_RELAY is not None else None
        )

        self.door = (
            Pin(config.PIN_DOOR, Pin.IN, Pin.PULL_UP)
            if config.PIN_DOOR is not None else None
        )

        self.wdt = machine.WDT(timeout=8000) if config.USE_WDT else None

        self.wlan = None
        self.lock_at = None
        self.last_uid = None
        self.last_t = 0
        self.last_poll = 0
        self.door_alarm = False

    def feed(self):
        if self.wdt:
            self.wdt.feed()

    def event(self, etype, message):
        api(
            "POST",
            "/api/event",
            {
                "reader": config.READER_ID,
                "type": etype,
                "message": message
            }
        )

    def wifi(self):
        wlan = network.WLAN(network.STA_IF)
        wlan.active(True)

        if wlan.isconnected():
            return wlan

        wlan.connect(config.WIFI_SSID, config.WIFI_PASSWORD)

        t0 = time.ticks_ms()

        while not wlan.isconnected():
            self.feed()

            self.fb.b.value(1)
            self.fb.r.value(0)
            time.sleep_ms(200)

            self.fb.b.value(0)
            self.fb.r.value(1)
            time.sleep_ms(200)

            if time.ticks_diff(time.ticks_ms(), t0) > 30000:
                machine.reset()

        self.fb.off()
        return wlan

    def unlock(self):
        if self.relay:
            self.relay.value(1)

        self.lock_at = time.ticks_add(
            time.ticks_ms(),
            config.UNLOCK_MS
        )

    def relock(self):
        if self.relay:
            self.relay.value(0)

        self.lock_at = None
        self.event("lock", "Door re-locked")

    def check_door(self):
        if not self.door:
            return

        is_open = self.door.value() == 1

        if is_open and self.lock_at is None and not self.door_alarm:
            self.door_alarm = True
            self.event("tamper", "Door opened while locked (forced entry?)")
            self.fb.alert()

        elif not is_open:
            self.door_alarm = False

    def handle_card(self, raw):
        fb = self.fb
        uid = hexs(raw[:4])

        opened = self.rdr.open(raw)
        block = self.rdr.read() if opened else None

        status, resp = api(
            "POST",
            "/api/tap",
            {
                "reader": config.READER_ID,
                "uid": uid,
                "block": hexs(block) if block else ""
            }
        )

        if status != 200 or not resp:
            self.rdr.close()
            fb.error()
            return

        if resp.get("result") != "granted":
            self.rdr.close()
            fb.show(resp.get("ui", "deny"))
            print("denied:", resp.get("reason"))
            return

        self.unlock()

        new_block = ubinascii.unhexlify(resp["block"])
        ok = False

        try:
            ok = self.rdr.write(new_block) and self.rdr.read() == new_block
        finally:
            self.rdr.close()

        if ok:
            api(
                "POST",
                "/api/confirm",
                {
                    "reader": config.READER_ID,
                    "uid": uid
                }
            )
            fb.granted()

        else:
            self.event(
                "system",
                "Counter write-back failed for " + uid + " - keep card on reader"
            )
            fb.error()

    def get_commands(self):
        status, resp = api(
            "GET",
            "/api/commands?reader=" + config.READER_ID
        )

        if status != 200 or not resp:
            return []

        if isinstance(resp, list):
            return resp

        if isinstance(resp, dict):
            commands = resp.get("commands")

            if commands is None:
                commands = resp.get("items")

            if commands is None:
                commands = resp.get("pending")

            if commands is None:
                commands = resp.get("command")

            if isinstance(commands, list):
                return commands

            if isinstance(commands, dict):
                return [commands]

            if "id" in resp and "type" in resp:
                return [resp]

        return []

    def run_command(self, cmd):
        fb = self.fb

        cid = cmd["id"]
        ctype = cmd["type"]

        base = "/api/commands/%d/" % cid

        deadline = time.ticks_add(time.ticks_ms(), 30000)
        blink = 0

        print("Admin command waiting:", ctype, "ID:", cid)

        while time.ticks_diff(deadline, time.ticks_ms()) > 0:
            self.feed()

            blink ^= 1
            fb.b.value(blink)

            raw = self.rdr.poll()

            if raw:
                fb.b.value(0)

                uid = hexs(raw[:4])
                print("Command card detected:", uid)

                opened = self.rdr.open(raw)

                if ctype == "write":

                    if not opened:
                        self.rdr.close()

                        api(
                            "POST",
                            base + "done",
                            {
                                "reader": config.READER_ID,
                                "ok": False,
                                "error": "could not authenticate card (non-default key?)"
                            }
                        )

                        fb.denied()
                        return

                    status, resp = api(
                        "POST",
                        base + "claim",
                        {
                            "reader": config.READER_ID,
                            "uid": uid
                        }
                    )

                    if status != 200 or not resp:
                        print("Command claim failed:", status, resp)
                        self.rdr.close()
                        fb.denied()
                        return

                    try:
                        block = ubinascii.unhexlify(resp["block"])

                        ok = (
                            len(block) == 16
                            and self.rdr.write(block)
                            and self.rdr.read() == block
                        )

                    except Exception as e:
                        print("Write error:", e)
                        ok = False

                    finally:
                        self.rdr.close()

                    api(
                        "POST",
                        base + "done",
                        {
                            "reader": config.READER_ID,
                            "ok": ok,
                            "error": "" if ok else "write or verify failed"
                        }
                    )

                    if ok:
                        print("Admin write successful:", uid)
                        fb.granted()
                    else:
                        print("Admin write failed:", uid)
                        fb.error()

                else:
                    block = self.rdr.read() if opened else None
                    self.rdr.close()

                    api(
                        "POST",
                        base + "done",
                        {
                            "reader": config.READER_ID,
                            "ok": block is not None,
                            "uid": uid,
                            "block": hexs(block) if block else "",
                            "error": "" if block else "card authentication or read failed"
                        }
                    )

                    if block:
                        print("Admin read successful:", uid)
                        fb.granted()
                    else:
                        fb.error()

                self.last_uid = uid
                self.last_t = time.ticks_ms()

                return

            time.sleep_ms(150)

        fb.b.value(0)

        api(
            "POST",
            base + "done",
            {
                "reader": config.READER_ID,
                "ok": False,
                "error": "timeout: no card presented"
            }
        )

        print("Admin command timed out:", cid)
        fb.denied()

    def run(self):
        self.wlan = self.wifi()

        print("Wi-Fi connected:", self.wlan.isconnected())
        print("Pico IP:", self.wlan.ifconfig())
        print("Server URL:", config.SERVER_URL)

        self.event("system", "Reader booted")
        self.fb.beep(60)

        self.last_poll = time.ticks_ms()

        while True:
            self.feed()

            now = time.ticks_ms()


            if time.ticks_diff(now, self.last_poll) >= config.POLL_MS:
                self.last_poll = now

                commands = self.get_commands()

                if commands:
                    for cmd in commands:
                        print("Received admin command:", cmd)
                        self.run_command(cmd)

                    continue

            raw = self.rdr.poll()

            if raw:
                uid = hexs(raw[:4])
                now = time.ticks_ms()

                if not (
                    uid == self.last_uid
                    and time.ticks_diff(now, self.last_t) < config.COOLDOWN_MS
                ):
                    self.last_uid = uid
                    self.handle_card(raw)
                    self.last_t = time.ticks_ms()

            time.sleep_ms(80)


if __name__ == "__main__":
    try:
        Node().run()

    except KeyboardInterrupt:
        raise

    except Exception as e:
        import sys
        sys.print_exception(e)

        if config.AUTO_RESET_ON_CRASH:
            time.sleep(3)
            machine.reset()

