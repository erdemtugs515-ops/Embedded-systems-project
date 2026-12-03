# MFRC522 library for Raspberry Pi Pico W editted to fit the current RC522 installed on the Joy-it board. Original creator: https://github.com/danjperron/micropython-mfrc522
# SPI0: SCK GP18, MOSI GP19, MISO GP16
# Compatible with MIFARE Classic ISO14443A cards

from machine import Pin, SPI
import time


class MFRC522:

    OK = 0
    NOTAGERR = 1
    ERR = 2

    REQIDL = 0x26
    REQALL = 0x52

    AUTHENT1A = 0x60
    AUTHENT1B = 0x61

    PICC_ANTICOLL1 = 0x93
    PICC_ANTICOLL2 = 0x95
    PICC_ANTICOLL3 = 0x97

    # MFRC522 registers
    CommandReg = 0x01
    CommIEnReg = 0x02
    CommIrqReg = 0x04
    ErrorReg = 0x06
    Status2Reg = 0x08
    FIFODataReg = 0x09
    FIFOLevelReg = 0x0A
    ControlReg = 0x0C
    BitFramingReg = 0x0D
    ModeReg = 0x11
    TxControlReg = 0x14
    TxASKReg = 0x15
    CRCResultRegH = 0x21
    CRCResultRegL = 0x22
    TModeReg = 0x2A
    TPrescalerReg = 0x2B
    TReloadRegH = 0x2C
    TReloadRegL = 0x2D
    VersionReg = 0x37

    PCD_IDLE = 0x00
    PCD_TRANSCEIVE = 0x0C
    PCD_AUTHENT = 0x0E
    PCD_CALCCRC = 0x03
    PCD_RESETPHASE = 0x0F

    def __init__(self, sck, mosi, miso, rst, cs,
                 baudrate=1000000, spi_id=0):

        self.cs = Pin(cs, Pin.OUT, value=1)
        self.rst = Pin(rst, Pin.OUT, value=1)

        self.spi = SPI(
            spi_id,
            baudrate=baudrate,
            polarity=0,
            phase=0,
            sck=Pin(sck),
            mosi=Pin(mosi),
            miso=Pin(miso)
        )

        self.init()

    def _wreg(self, reg, val):
        self.cs.value(0)
        self.spi.write(bytes([
            ((reg << 1) & 0x7E),
            val & 0xFF
        ]))
        self.cs.value(1)

    def _rreg(self, reg):
        self.cs.value(0)
        self.spi.write(bytes([((reg << 1) & 0x7E) | 0x80]))
        val = self.spi.read(1, 0x00)[0]
        self.cs.value(1)
        return val

    def _set(self, reg, mask):
        self._wreg(reg, self._rreg(reg) | mask)

    def _clear(self, reg, mask):
        self._wreg(reg, self._rreg(reg) & (~mask & 0xFF))

    def reset(self):
        self._wreg(self.CommandReg, self.PCD_RESETPHASE)
        time.sleep_ms(50)

    def antenna_on(self, on=True):
        if on:
            self._set(self.TxControlReg, 0x03)
        else:
            self._clear(self.TxControlReg, 0x03)

    def init(self):
        self.rst.value(0)
        time.sleep_ms(5)
        self.rst.value(1)
        time.sleep_ms(50)

        self.reset()

        self._wreg(self.TModeReg, 0x8D)
        self._wreg(self.TPrescalerReg, 0x3E)
        self._wreg(self.TReloadRegL, 30)
        self._wreg(self.TReloadRegH, 0)

        self._wreg(self.TxASKReg, 0x40)
        self._wreg(self.ModeReg, 0x3D)

        self.antenna_on(True)

    def _tocard(self, command, send):

        recv = []
        bits = 0

        if command == self.PCD_AUTHENT:
            irq_en = 0x12
            wait_irq = 0x10
        elif command == self.PCD_TRANSCEIVE:
            irq_en = 0x77
            wait_irq = 0x30
        else:
            return self.ERR, [], 0

        self._wreg(self.CommIEnReg, irq_en | 0x80)
        self._wreg(self.CommIrqReg, 0x7F)
        self._wreg(self.FIFOLevelReg, 0x80)
        self._wreg(self.CommandReg, self.PCD_IDLE)

        for value in send:
            self._wreg(self.FIFODataReg, value)

        self._wreg(self.CommandReg, command)

        if command == self.PCD_TRANSCEIVE:
            self._set(self.BitFramingReg, 0x80)

        timeout = 2000

        while timeout > 0:
            irq = self._rreg(self.CommIrqReg)
            if irq & 0x01 or irq & wait_irq:
                break
            timeout -= 1

        self._clear(self.BitFramingReg, 0x80)

        if timeout == 0:
            return self.ERR, [], 0

        error = self._rreg(self.ErrorReg)

        if error & 0x1B:
            return self.ERR, [], 0

        irq = self._rreg(self.CommIrqReg)

        if irq & 0x01:
            return self.NOTAGERR, [], 0

        if command == self.PCD_TRANSCEIVE:

            count = self._rreg(self.FIFOLevelReg)
            last_bits = self._rreg(self.ControlReg) & 0x07

            if count > 16:
                return self.ERR, [], 0

            if count:
                bits = (count - 1) * 8 + last_bits if last_bits else count * 8

                for _ in range(count):
                    recv.append(self._rreg(self.FIFODataReg))

        return self.OK, recv, bits

    def request(self, mode):

        self._wreg(self.BitFramingReg, 0x07)

        status, recv, bits = self._tocard(
            self.PCD_TRANSCEIVE,
            [mode]
        )

        if status != self.OK or bits != 16:
            return self.ERR, bits

        return self.OK, bits

    def anticoll(self, anticoll_n):

        self._wreg(self.BitFramingReg, 0x00)

        status, recv, bits = self._tocard(
            self.PCD_TRANSCEIVE,
            [anticoll_n, 0x20]
        )

        if status != self.OK:
            return status, recv

        if len(recv) != 5:
            return self.ERR, recv

        checksum = recv[0] ^ recv[1] ^ recv[2] ^ recv[3]

        if checksum != recv[4]:
            return self.ERR, recv

        return self.OK, recv

    def _crc(self, data):

        self._clear(self.DivIrqReg if hasattr(self, "DivIrqReg") else 0x05, 0x04)
        self._wreg(self.FIFOLevelReg, 0x80)

        for value in data:
            self._wreg(self.FIFODataReg, value)

        self._wreg(self.CommandReg, self.PCD_CALCCRC)

        timeout = 5000

        while timeout > 0:
            if self._rreg(0x05) & 0x04:
                break
            timeout -= 1

        if timeout == 0:
            return [0, 0]

        return [
            self._rreg(self.CRCResultRegL),
            self._rreg(self.CRCResultRegH)
        ]

    def PcdSelect(self, serial, anticoll_n):

        data = [anticoll_n, 0x70] + list(serial[:5])
        crc = self._crc(data)
        data += crc

        status, recv, bits = self._tocard(
            self.PCD_TRANSCEIVE,
            data
        )

        return 1 if status == self.OK and bits == 24 else 0

    def SelectTag(self, uid):

        uid = list(uid[:4])

        if len(uid) != 4:
            return self.ERR, []

        bcc = uid[0] ^ uid[1] ^ uid[2] ^ uid[3]
        serial = uid + [bcc]

        if not self.PcdSelect(serial, self.PICC_ANTICOLL1):
            return self.ERR, []

        return self.OK, uid

    def SelectTagSN(self):
        status, uid = self.anticoll(self.PICC_ANTICOLL1)

        if status != self.OK:
            return self.ERR, []

        if self.PcdSelect(uid, self.PICC_ANTICOLL1):
            return self.OK, uid[:4]

        return self.ERR, []

    def auth(self, mode, addr, key, uid):
        self._wreg(self.CommandReg, self.PCD_IDLE)

        status, recv, bits = self._tocard(
            self.PCD_AUTHENT,
            [mode, addr] + list(key[:6]) + list(uid[:4])
        )

        if status != self.OK:
            return self.ERR

        if self._rreg(self.Status2Reg) & 0x08:
            return self.OK

        return self.ERR

    def stop_crypto1(self):
        self._clear(self.Status2Reg, 0x08)

    def read(self, addr):

        data = [0x30, addr]
        data += self._crc(data)

        status, recv, bits = self._tocard(
            self.PCD_TRANSCEIVE,
            data
        )

        if status != self.OK or len(recv) != 18:
            return self.ERR, []

        return self.OK, recv[:16]

    def write(self, addr, data):

        if len(data) != 16:
            return self.ERR

        buf = [0xA0, addr]
        buf += self._crc(buf)

        status, recv, bits = self._tocard(
            self.PCD_TRANSCEIVE,
            buf
        )

        if status != self.OK or bits != 4 or not recv:
            return self.ERR

        if (recv[0] & 0x0F) != 0x0A:
            return self.ERR

        buf = list(data) + self._crc(data)

        status, recv, bits = self._tocard(
            self.PCD_TRANSCEIVE,
            buf
        )

        if status != self.OK or bits != 4 or not recv:
            return self.ERR

        if (recv[0] & 0x0F) != 0x0A:
            return self.ERR

        return self.OK

