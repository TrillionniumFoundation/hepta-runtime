"""Authoring input only; numerical execution is generated HIA assembly."""

SOURCE = r'''
def first_hit(s:readbuf, o:mutbuf, w:mutbuf) -> u32:
    if length(s) != 656:
        return 4294967295
    if length(o) < 152 or length(w) < 152:
        return 4294967293
    if read64(s, 0) != MAGIC:
        return 4294967295
    n = read64(s, 8)
    if n > 8:
        return 4294967292
    if admit(s, n) == 0:
        return 4294967292
    fill_range(w, 0, 152, 0)
    put(w, 0, n)
    if backward(s, w, n) == 0:
        return 4294967291
    if forward(s, w, n) == 0:
        return 4294967291
    if roots(s, w, n) == 0:
        return 4294967291
    i = 0
    while i < 152:
        put(o, i, get(w, i))
        i = i + 8
    return 152

def admit(s:readbuf, n:u64) -> u64:
    i = 0
    while i < n:
        if finite(read64(s, 528 + i * 8)) == False:
            return 0
        x = read64(s, 592 + i * 8)
        a = x & 9223372036854775807
        if a > 4607182418800017408:
            return 0
        if x > 9223372036854775807 and a != 0:
            return 0
        j = 0
        while j < n:
            x = read64(s, 16 + (i * 8 + j) * 8)
            a = x & 9223372036854775807
            if j <= i:
                if a != 0:
                    return 0
            else:
                if a > 4607182418800017408:
                    return 0
                if x > 9223372036854775807 and a != 0:
                    return 0
            j = j + 1
        i = i + 1
    return 1

def backward(s:readbuf, w:mutbuf, n:u64) -> u64:
    i = n
    while i > 0:
        i = i - 1
        value = read64(s, 528 + i * 8)
        j = i + 1
        while j < n:
            term = multiply(read64(s, 16 + (i * 8 + j) * 8), get(w, 8 + j * 8))
            if finite(term) == False:
                return 0
            value = add(value, term)
            if finite(value) == False:
                return 0
            j = j + 1
        put(w, 8 + i * 8, value)
    return 1

def forward(s:readbuf, w:mutbuf, n:u64) -> u64:
    i = 0
    while i < n:
        put(w, 72 + i * 8, read64(s, 592 + i * 8))
        i = i + 1
    i = 0
    while i < n:
        j = i + 1
        while j < n:
            term = multiply(get(w, 72 + i * 8), read64(s, 16 + (i * 8 + j) * 8))
            if finite(term) == False:
                return 0
            value = add(get(w, 72 + j * 8), term)
            if finite(value) == False:
                return 0
            put(w, 72 + j * 8, value)
            j = j + 1
        i = i + 1
    return 1

def roots(s:readbuf, w:mutbuf, n:u64) -> u64:
    left = 0
    right = 0
    i = 0
    while i < n:
        p = multiply(read64(s, 592 + i * 8), get(w, 8 + i * 8))
        q = multiply(get(w, 72 + i * 8), read64(s, 528 + i * 8))
        if finite(p) == False or finite(q) == False:
            return 0
        left = add(left, p)
        right = add(right, q)
        if finite(left) == False or finite(right) == False:
            return 0
        i = i + 1
    put(w, 136, left)
    put(w, 144, right)
    return 1
'''
