"""Pinned x86_64 glibc fenv interface; no FP arithmetic or target work on import."""
import ctypes
import struct


class FloatEnvironment:
    def __init__(self, need, libc):
        self.need = need
        self.get_function, self.set_function = libc.fegetenv, libc.fesetenv
        for function in (self.get_function, self.set_function):
            function.argtypes = [ctypes.c_void_p]
            function.restype = ctypes.c_int
        self.get_intents = self.get_returns = self.set_intents = self.set_returns = 0

    def get(self):
        self.need(self.get_intents < 36754, "36754 actual fenv read cap")
        raw = (ctypes.c_ubyte * 32)()
        self.get_intents += 1
        status = self.get_function(ctypes.addressof(raw))
        self.get_returns += 1
        self.need(status == 0, "fegetenv returned success")
        data = bytes(raw)
        return data, struct.unpack_from("<I", data, 28)[0]

    def set(self, data):
        self.need(type(data) is bytes and len(data) == 32 and self.set_intents < 18376,
                  "18376 actual fenv restoration/setup cap")
        raw = (ctypes.c_ubyte * 32).from_buffer_copy(data)
        self.set_intents += 1
        status = self.set_function(ctypes.addressof(raw))
        self.set_returns += 1
        self.need(status == 0, "fesetenv returned success")

    def require_default_controls(self, data, mxcsr):
        control = struct.unpack_from("<H", data, 0)[0]
        self.need((mxcsr & 0xFFC0) == 0x1F80 and (control & 0x0C3F) == 0x003F,
                  "RNE, gradual underflow, all FP exceptions masked at host boundary")

    def case_environment(self, original, ordinal):
        """Real-input RNE call; original full caller MXCSR restored after each call."""
        value = bytearray(original)
        old = struct.unpack_from("<I", value, 28)[0]
        mode = 0
        mxcsr = (old & ~0xFFFF) | 0x1F80 | (mode << 13)
        struct.pack_into("<I", value, 28, mxcsr)
        return bytes(value), mode, mxcsr

    def counts(self):
        return {"fegetenv_intents":self.get_intents, "fegetenv_returns":self.get_returns,
                "fesetenv_intents":self.set_intents, "fesetenv_returns":self.set_returns}
