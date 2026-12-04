#!/usr/bin/env python3
# Send key presses to the X display in $DISPLAY through XTest (ctypes, no
# xdotool needed). Usage: xkey.py Return [Tab ...]   — used to acknowledge the
# "Interactive logon: Message" banner inside a headless xfreerdp window.
import ctypes, os, sys, time
x11 = ctypes.CDLL("libX11.so.6"); xtst = ctypes.CDLL("libXtst.so.6")
x11.XOpenDisplay.restype = ctypes.c_void_p
x11.XStringToKeysym.restype = ctypes.c_ulong
x11.XKeysymToKeycode.argtypes = [ctypes.c_void_p, ctypes.c_ulong]
xtst.XTestFakeKeyEvent.argtypes = [ctypes.c_void_p, ctypes.c_uint, ctypes.c_int, ctypes.c_ulong]
x11.XFlush.argtypes = [ctypes.c_void_p]
d = x11.XOpenDisplay(None)
if not d: sys.exit("cannot open display " + os.environ.get("DISPLAY", ""))
for name in sys.argv[1:]:
    kc = x11.XKeysymToKeycode(d, x11.XStringToKeysym(name.encode()))
    xtst.XTestFakeKeyEvent(d, kc, 1, 0); x11.XFlush(d); time.sleep(0.05)
    xtst.XTestFakeKeyEvent(d, kc, 0, 0); x11.XFlush(d); time.sleep(0.1)
print("sent", sys.argv[1:])
