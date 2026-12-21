"""Independent Fraction reference; no native divider test is rerun here."""
from fractions import Fraction
import struct
from layout import SIGN,MAGNITUDE,EXPONENT

def value(word):return struct.unpack('<d',struct.pack('<Q',word))[0]
def word(value):return struct.unpack('<Q',struct.pack('<d',value))[0]

def exact_quotient(x,y):
    if x&MAGNITUDE==0:return x&SIGN
    ratio=Fraction.from_float(value(x))/Fraction.from_float(value(y))
    try:return word(float(ratio))
    except OverflowError:return (x&SIGN)|EXPONENT
