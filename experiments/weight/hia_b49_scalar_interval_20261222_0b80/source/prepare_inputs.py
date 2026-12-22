"""Saved-word transport plus synthetic oracle; never solves actual intervals."""
from fractions import Fraction as F
import hashlib
import math
import re
import struct

from bind_saved_event import bind, jb, jload, need
from fixed_fixtures import cases as fixture_cases
from independent_reference import exact_word, expected, input_wire, MAGIC_OUT, NONE


def fraction_word(text):
    need(type(text) is str and 0 < len(text) <= 1024 and
         re.fullmatch(r'-?(?:0|[1-9][0-9]*)(?:/[1-9][0-9]*)?',text) is not None,
         'bounded canonical rational endpoint spelling')
