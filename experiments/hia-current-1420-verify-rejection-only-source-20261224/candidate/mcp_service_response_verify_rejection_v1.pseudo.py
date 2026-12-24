def advance(s:readbuf, o:mutbuf, w:mutbuf) -> u32:
    phase = get(w, 0)
    result = get(w, 8)
    if phase == 0:
        if get(w, 456) == 1:
            return decode(o, w, 20, get(w, 33056), get(w, 33056 + 8))
        at = text_bank_0(w, 9, 100663296)
        at = cp(w, 33072, at)
        at = text_bank_0(w, 10, at)
        at = decimal(w, at, get(w, 280))
        at = text_bank_0(w, 11, at)
        if get(w, 272) == 1:
            at = text_bank_0(w, 1, at)
        else:
            at = text_bank_0(w, 2, at)
        at = text_bank_0(w, 12, at)
        at = cp(w, 33056, at)
        at = text_bank_0(w, 13, at)
        if get(w, 280) == 4:
            at = cp(w, 33040, at)
        else:
            at = text_bank_0(w, 0, at)
        at = text_bank_0(w, 4, at)
        if at - 100663296 > 9437184:
            return 0
        return pure(o, w, 1, 1, 100663296, at - 100663296, 50331648, 8389120, 134217728, 28311616)
    if phase == 1:
        if result == 0 or result > 8389120:
            return 0
        put(w, 232, 50331648)
        put(w, 240, result)
        put(w, 248, 0)
        return enter(w, 2, 19)
    if phase == 20:
        completion = 0
        if get(w, 264) == 12:
            if result < 4294967292 and get(w, 280) == 4 and str_is(w, field(w, 26), 0):
                completion = 1
        else:
            if result < 4294967292 and get(w, 280) == 2 and (str_is(w, field(w, 26), 0) or str_is(w, field(w, 26), 1)):
                completion = 1
            elif get(w, 264) == 1 or get(w, 264) == 3 or get(w, 264) == 5:
                completion = 2
        put(w, 464, completion)
        return audit(w, 5, 21, 2)
    if phase == 21:
        return enter(w, 5, 0)
    if phase == 100:
        return decode(o, w, 101, get(w, 32992), get(w, 32992 + 8))
    if phase == 101:
        if result >= 4294967292:
            return 0
        changed = 0
        if get(w, 264) != 1 and get(w, 264) != 12 and string_eq(w, field(w, 13), 33264) == False:
            changed = 1
        put(w, 296, changed)
        at = text_bank_0(w, 14, 100663296)
        at = cp(w, 32992, at)
        at = text_bank_0(w, 15, at)
        at = cp(w, 33024, at)
        at = text_bank_0(w, 4, at)
        put(w, 1480, 100663296)
        put(w, 1488, at - 100663296)
        put(w, 1496, 0)
        return sha(o, w, 102, 0, 1)
    if phase == 102 or phase == 103:
        if result != 0:
            return 0
        if get(w, 1496) == get(w, 1488):
            return sha(o, w, 104, 2, 1)
        size = get(w, 1488) - get(w, 1496)
        if size > 65536:
            size = 65536
        copy_state(w, get(w, 1480) + get(w, 1496), 131072 + 1, size)
        put(w, 1496, get(w, 1496) + size)
        return sha(o, w, 103, 1, size + 1)
    if phase == 104:
        if result != 32:
            return 0
        at = rejection(w)
        bind(w, 33056, 117440512, at - 117440512)
        put(w, 280, 2)
        put(w, 134217728, choose(get(w, 264) == 7, 3, choose(get(w, 264) == 12, 3, choose(get(w, 264) == 16, 12, get(w, 264)))))
        cp(w, 33264, 134217728 + 8)
        return pure(o, w, 105, 8, 117440512, at - 117440512, 100663296, 1048576, 134217728, 33554432)
    if phase == 105:
        if result != 0:
            return 0
        return enter(w, 5, 0)
    return 0

def rejection(w:mutbuf) -> u64:
    at = text_bank_1(w, 0, 117440512)
    if get(w, 296) != 0:
        at = text_bank_1(w, 1, at)
    else:
        at = text_bank_1(w, 2, at)
    at = text_bank_1(w, 3, at)
    reason = get(w, 288)
    if reason == 2:
        at = text_bank_1(w, 4, at)
    elif reason == 3:
        at = text_bank_1(w, 5, at)
    elif reason == 4:
        at = text_bank_1(w, 6, at)
    else:
        at = text_bank_1(w, 7, at)
    at = text_bank_1(w, 8, at)
    if get(w, 296) != 0:
        at = text_bank_1(w, 9, at)
    else:
        at = text_bank_1(w, 10, at)
    at = text_bank_1(w, 11, at)
    at = encode_hex(w, 196608, at)
    return text_bank_1(w, 12, at)

def get(w:mutbuf, at:u64) -> u64:
    return word_load(w, at)

def put(w:mutbuf, at:u64, value:u64) -> u64:
    word_store(w, at, value)
    return 0

def getn(w:mutbuf, at:u64, count:u64) -> u64:
    value = 0
    index = 0
    while index < count:
        value = value | (byte(w, at + index) << (index * 8))
        index = index + 1
    return value

def decode(o:mutbuf, w:mutbuf, phase:u64, source:u64, size:u64) -> u32:
    put(w, 0, phase)
    put(w, 72, source)
    put(w, 80, size)
    put(w, 201326592 + 48, 262144)
    put(w, 201326592 + 56, 128)
    put(o, 0, source)
    put(o, 8, size)
    put(o, 16, 167772160)
    put(o, 24, 33554432)
    put(o, 32, 201326592)
    put(o, 40, 33554432)
    return 4

def sha(o:mutbuf, w:mutbuf, phase:u64, command:u64, size:u64) -> u32:
    put(w, 0, phase)
    store(w, 131072, command)
    put(o, 0, size)
    return 3

def enter(w:mutbuf, module:u64, phase:u64) -> u32:
    put(w, 16, module)
    put(w, 0, phase)
    put(w, 8, 0)
    return 6

def copy_state(w:mutbuf, source:u64, target:u64, size:u64) -> u64:
    index = 0
    while index + 8 <= size:
        put(w, target + index, get(w, source + index))
        index = index + 8
    while index < size:
        store(w, target + index, byte(w, source + index))
        index = index + 1
    return target + size

def equal(w:mutbuf, left:u64, right:u64, size:u64) -> bool:
    index = 0
    while index + 8 <= size:
        if get(w, left + index) != get(w, right + index):
            return False
        index = index + 8
    while index < size:
        if byte(w, left + index) != byte(w, right + index):
            return False
        index = index + 1
    return True

def bind(w:mutbuf, slot:u64, at:u64, size:u64) -> u64:
    put(w, slot, at)
    put(w, slot + 8, size)
    return 0

def cp(w:mutbuf, slot:u64, target:u64) -> u64:
    return copy_state(w, get(w, slot), target, get(w, slot + 8))

def lookup(w:mutbuf, parent:u64, name:u64) -> u64:
    if parent == 18446744073709551615 or get(w, parent) != 6:
        return 18446744073709551615
    child = get(w, parent + 24)
    found = 18446744073709551615
    while child != 18446744073709551615:
        row = 167772160 + 64 + child * 72
        if key_id(w, 167772160 + get(w, row + 40), get(w, row + 48)) == name:
            found = row
        child = get(w, row + 16)
    return found

def field(w:mutbuf, name:u64) -> u64:
    return lookup(w, 167772160 + 64, name)

def string_eq(w:mutbuf, row:u64, slot:u64) -> bool:
    if row == 18446744073709551615 or get(w, row) != 4 or get(w, row + 32) != get(w, slot + 8):
        return False
    return equal(w, 167772160 + get(w, row + 24), get(w, slot), get(w, slot + 8))

def str_is(w:mutbuf, row:u64, literal:u64) -> bool:
    if row == 18446744073709551615 or get(w, row) != 4:
        return False
    return text_is(w, 167772160 + get(w, row + 24), get(w, row + 32), literal)

def decimal(w:mutbuf, at:u64, value:u64) -> u64:
    if value == 0:
        store(w, at, 48)
        return at + 1
    count = 0
    while value != 0:
        store(w, 24576 + count, 48 + value % 10)
        count = count + 1
        value = value // 10
    while count != 0:
        count = count - 1
        store(w, at, byte(w, 24576 + count))
        at = at + 1
    return at

def hex_digit(value:u64) -> u64:
    return choose(value < 10, 48 + value, 87 + value)

def pure(o:mutbuf, w:mutbuf, phase:u64, role:u64, source:u64, size:u64, output:u64, capacity:u64, workspace:u64, workspace_size:u64) -> u32:
    put(w, 0, phase)
    put(o, 0, role)
    put(o, 8, source)
    put(o, 16, size)
    put(o, 24, output)
    put(o, 32, capacity)
    put(o, 40, workspace)
    put(o, 48, workspace_size)
    return 5

def encode_hex(w:mutbuf, source:u64, target:u64) -> u64:
    index = 0
    while index < 32:
        ch = byte(w, source + index)
        store(w, target + index * 2, hex_digit(ch >> 4))
        store(w, target + index * 2 + 1, hex_digit(ch & 15))
        index = index + 1
    return target + 64

def audit(w:mutbuf, module:u64, phase:u64, operation:u64) -> u32:
    put(w, 1992, module)
    put(w, 2000, phase)
    put(w, 1920, operation)
    return enter(w, 9, 0)

def text_bank_0(w:mutbuf, kind:u64, at:u64) -> u64:
    if kind == 0:
        store(w, at + 0, 110)
        store(w, at + 1, 117)
        store(w, at + 2, 108)
        store(w, at + 3, 108)
        return at + 4
    if kind == 1:
        store(w, at + 0, 116)
        store(w, at + 1, 114)
        store(w, at + 2, 117)
        store(w, at + 3, 101)
        return at + 4
    if kind == 2:
        store(w, at + 0, 102)
        store(w, at + 1, 97)
        store(w, at + 2, 108)
        store(w, at + 3, 115)
        store(w, at + 4, 101)
        return at + 5
    if kind == 3:
        store(w, at + 0, 44)
        return at + 1
    if kind == 4:
        store(w, at + 0, 125)
        return at + 1
    if kind == 5:
        store(w, at + 0, 58)
        return at + 1
    if kind == 6:
        store(w, at + 0, 34)
        return at + 1
    if kind == 7:
        store(w, at + 0, 10)
        return at + 1
    if kind == 8:
        return at + 0
    if kind == 9:
        store(w, at + 0, 123)
        store(w, at + 1, 34)
        store(w, at + 2, 105)
        store(w, at + 3, 100)
        store(w, at + 4, 34)
        store(w, at + 5, 58)
        return at + 6
    if kind == 10:
        put(w, at + 0, 4189021028785791532)
        return at + 8
    if kind == 11:
        put(w, at + 0, 7958534973557645868)
        store(w, at + 8, 34)
        store(w, at + 9, 58)
        return at + 10
    if kind == 12:
        put(w, at + 0, 7020949612675473964)
        store(w, at + 8, 100)
        store(w, at + 9, 34)
        store(w, at + 10, 58)
        return at + 11
    if kind == 13:
        store(w, at + 0, 44)
        store(w, at + 1, 34)
        store(w, at + 2, 117)
        store(w, at + 3, 114)
        store(w, at + 4, 105)
        store(w, at + 5, 34)
        store(w, at + 6, 58)
        return at + 7
    if kind == 14:
        put(w, at + 0, 7308626857453232763)
        store(w, at + 8, 110)
        store(w, at + 9, 116)
        store(w, at + 10, 115)
        store(w, at + 11, 34)
        store(w, at + 12, 58)
        return at + 13
    if kind == 15:
        put(w, at + 0, 4189029829275034156)
        return at + 8
    return at

def text_bank_1(w:mutbuf, kind:u64, at:u64) -> u64:
    if kind == 0:
        put(w, at + 0, 7021802786688017019)
        put(w, at + 8, 7598542776407389283)
        put(w, at + 16, 8098994001109216879)
        put(w, at + 24, 7002641575955030388)
        put(w, at + 32, 8386105122646549863)
        put(w, at + 40, 3180158670531294825)
        put(w, at + 48, 4189036426395018530)
        put(w, at + 56, 4189022085447885435)
        return at + 64
    if kind == 1:
        put(w, at + 0, 6071207849068415010)
        put(w, at + 8, 4704083887285816385)
        store(w, at + 16, 78)
        store(w, at + 17, 71)
        store(w, at + 18, 69)
        store(w, at + 19, 68)
        store(w, at + 20, 34)
        return at + 21
    if kind == 2:
        put(w, at + 0, 5567646916709795874)
        put(w, at + 8, 5935548936337183561)
        store(w, at + 16, 69)
        store(w, at + 17, 70)
        store(w, at + 18, 85)
        store(w, at + 19, 83)
        store(w, at + 20, 69)
        store(w, at + 21, 68)
        store(w, at + 22, 34)
        return at + 23
    if kind == 3:
        put(w, at + 0, 7811882181195997740)
        put(w, at + 8, 7018413018159603571)
        put(w, at + 16, 7812748569863156835)
        put(w, at + 24, 7449362198107595308)
        store(w, at + 32, 101)
        store(w, at + 33, 34)
        store(w, at + 34, 58)
        return at + 35
    if kind == 4:
        put(w, at + 0, 8386092971325999138)
        put(w, at + 8, 7018969010082376801)
        put(w, at + 16, 7594230311113025390)
        put(w, at + 24, 8367813887758656371)
        put(w, at + 32, 7310030993675543912)
        put(w, at + 40, 8247338242305717358)
        put(w, at + 48, 8027214857960186721)
        put(w, at + 56, 8386095523104318834)
        put(w, at + 64, 7309940746703302249)
        store(w, at + 72, 113)
        store(w, at + 73, 117)
        store(w, at + 74, 101)
        store(w, at + 75, 115)
        store(w, at + 76, 116)
        store(w, at + 77, 34)
        return at + 78
    if kind == 5:
        put(w, at + 0, 8390875846906824738)
        put(w, at + 8, 7017488328628987497)
        put(w, at + 16, 7021147439154689136)
        put(w, at + 24, 8462017904909510772)
        put(w, at + 32, 7526676497091359604)
        put(w, at + 40, 8391447924254515301)
        put(w, at + 48, 2338621028837647461)
        put(w, at + 56, 7526748011450625633)
        put(w, at + 64, 2484125973913497632)
        return at + 72
    if kind == 6:
        put(w, at + 0, 7454127124413761570)
        put(w, at + 8, 7286951140991004021)
        put(w, at + 16, 7526676492812903288)
        put(w, at + 24, 8391447924254515301)
        put(w, at + 32, 7019267274282394725)
        put(w, at + 40, 8026013101498984812)
        store(w, at + 48, 117)
        store(w, at + 49, 110)
        store(w, at + 50, 100)
        store(w, at + 51, 34)
        return at + 52
    if kind == 7:
        put(w, at + 0, 2334402177157647906)
        put(w, at + 8, 8462385097620932936)
        put(w, at + 16, 7020378893159964788)
        put(w, at + 24, 7234315324506862112)
        put(w, at + 32, 8171062582399497248)
        store(w, at + 40, 117)
        store(w, at + 41, 101)
        store(w, at + 42, 115)
        store(w, at + 43, 116)
        store(w, at + 44, 34)
        return at + 45
    if kind == 8:
        put(w, at + 0, 2478514032138527276)
        put(w, at + 8, 7883960640454402618)
        put(w, at + 16, 8319108855239892837)
        put(w, at + 24, 7309942718127304553)
        put(w, at + 32, 7598807741145641588)
        store(w, at + 40, 111)
        store(w, at + 41, 110)
        store(w, at + 42, 34)
        store(w, at + 43, 58)
        return at + 44
    if kind == 9:
        put(w, at + 0, 7526470944284832290)
        put(w, at + 8, 8392569456348324703)
        store(w, at + 16, 34)
        return at + 17
    if kind == 10:
        put(w, at + 0, 8386658473314575138)
        store(w, at + 8, 95)
        store(w, at + 9, 105)
        store(w, at + 10, 110)
        store(w, at + 11, 112)
        store(w, at + 12, 117)
        store(w, at + 13, 116)
        store(w, at + 14, 34)
        return at + 15
    if kind == 11:
        put(w, at + 0, 7310874250626346109)
        put(w, at + 8, 2466321560598705267)
        store(w, at + 16, 104)
        store(w, at + 17, 105)
        store(w, at + 18, 97)
        store(w, at + 19, 95)
        return at + 20
    if kind == 12:
        put(w, at + 0, 8463496752511724578)
        put(w, at + 8, 7307764886236963443)
        store(w, at + 16, 99)
        store(w, at + 17, 116)
        store(w, at + 18, 101)
        store(w, at + 19, 100)
        store(w, at + 20, 34)
        store(w, at + 21, 125)
        return at + 22
    return at

def key_id(w:mutbuf, at:u64, size:u64) -> u64:
    if size == 7:
        if ((getn(w, at + 0, 7) ^ 28548172593721968)) == 0:
            return 1
        if ((getn(w, at + 0, 7) ^ 32481168551668833)) == 0:
            return 4
        if ((getn(w, at + 0, 7) ^ 32783474438860643)) == 0:
            return 16
        if ((getn(w, at + 0, 7) ^ 28254628860223856)) == 0:
            return 23
    if size == 4:
        if ((getn(w, at + 0, 4) ^ 1953722216)) == 0:
            return 2
        if ((getn(w, at + 0, 4) ^ 1819242356)) == 0:
            return 18
        if ((getn(w, at + 0, 4) ^ 1684957547)) == 0:
            return 21
        if ((getn(w, at + 0, 4) ^ 1752457584)) == 0:
            return 25
    if size == 9:
        if ((getn(w, at + 0, 8) ^ 7594299761002378355) | (getn(w, at + 8, 1) ^ 114)) == 0:
            return 3
        if ((getn(w, at + 0, 8) ^ 8389754676633367137) | (getn(w, at + 8, 1) ^ 115)) == 0:
            return 17
    if size == 11:
        if ((getn(w, at + 0, 8) ^ 7664956650057654638) | (getn(w, at + 8, 3) ^ 7561839)) == 0:
            return 5
        if ((getn(w, at + 0, 8) ^ 8386114214840984175) | (getn(w, at + 8, 3) ^ 7237481)) == 0:
            return 8
        if ((getn(w, at + 0, 8) ^ 6878249410500846962) | (getn(w, at + 8, 3) ^ 7955819)) == 0:
            return 29
    if size == 5:
        if ((getn(w, at + 0, 5) ^ 521611275877)) == 0:
            return 6
        if ((getn(w, at + 0, 5) ^ 491496043109)) == 0:
            return 28
        if ((getn(w, at + 0, 5) ^ 499984984428)) == 0:
            return 40
    if size == 6:
        if ((getn(w, at + 0, 6) ^ 127996155557235)) == 0:
            return 7
        if ((getn(w, at + 0, 6) ^ 119182715674979)) == 0:
            return 9
        if ((getn(w, at + 0, 6) ^ 59602106411123)) == 0:
            return 12
        if ((getn(w, at + 0, 6) ^ 121437606408045)) == 0:
            return 22
        if ((getn(w, at + 0, 6) ^ 111477796466547)) == 0:
            return 24
        if ((getn(w, at + 0, 6) ^ 126948300911731)) == 0:
            return 26
        if ((getn(w, at + 0, 6) ^ 128009175786866)) == 0:
            return 27
    if size == 8:
        if ((getn(w, at + 0, 8) ^ 8243109469235798380)) == 0:
            return 10
        if ((getn(w, at + 0, 8) ^ 7235419221280450145)) == 0:
            return 39
    if size == 10:
        if ((getn(w, at + 0, 8) ^ 7089075335985461349) | (getn(w, at + 8, 2) ^ 25964)) == 0:
            return 11
        if ((getn(w, at + 0, 8) ^ 8030585974903895155) | (getn(w, at + 8, 2) ^ 29807)) == 0:
            return 34
    if size == 14:
        if ((getn(w, at + 0, 8) ^ 6874585867486519651) | (getn(w, at + 8, 6) ^ 59602106411123)) == 0:
            return 13
        if ((getn(w, at + 0, 8) ^ 8028075858292209765) | (getn(w, at + 8, 6) ^ 111482040573806)) == 0:
            return 32
        if ((getn(w, at + 0, 8) ^ 6873740313146646882) | (getn(w, at + 8, 6) ^ 59602106411123)) == 0:
            return 36
    if size == 13:
        if ((getn(w, at + 0, 8) ^ 8247611994986671971) | (getn(w, at + 8, 5) ^ 474315584609)) == 0:
            return 14
        if ((getn(w, at + 0, 8) ^ 8313489217069150071) | (getn(w, at + 8, 5) ^ 232820728168)) == 0:
            return 35
    if size == 17:
        if ((getn(w, at + 0, 8) ^ 6878241782302664036) | (getn(w, at + 8, 8) ^ 7594299761002378355) | (getn(w, at + 16, 1) ^ 114)) == 0:
            return 15
        if ((getn(w, at + 0, 8) ^ 7304678545391122800) | (getn(w, at + 8, 8) ^ 7809911856627410296) | (getn(w, at + 16, 1) ^ 101)) == 0:
            return 31
        if ((getn(w, at + 0, 8) ^ 6874584755257634679) | (getn(w, at + 8, 8) ^ 8245937412991248740) | (getn(w, at + 16, 1) ^ 121)) == 0:
            return 33
    if size == 3:
        if ((getn(w, at + 0, 3) ^ 6910581)) == 0:
            return 19
    if size == 2:
        if ((getn(w, at + 0, 2) ^ 25705)) == 0:
            return 20
    if size == 15:
        if ((getn(w, at + 0, 8) ^ 6878251652205078900) | (getn(w, at + 8, 7) ^ 32480047799690611)) == 0:
            return 30
    if size == 23:
        if ((getn(w, at + 0, 8) ^ 7520841461981798766) | (getn(w, at + 8, 8) ^ 7881144808086989925) | (getn(w, at + 16, 7) ^ 32777976645512801)) == 0:
            return 37
    if size == 21:
        if ((getn(w, at + 0, 8) ^ 7520841461981798766) | (getn(w, at + 8, 8) ^ 8313490372314557541) | (getn(w, at + 16, 5) ^ 232820728168)) == 0:
            return 38
    return 0

def text_is(w:mutbuf, at:u64, size:u64, kind:u64) -> bool:
    if kind == 0:
        return size == 9 and ((getn(w, at + 0, 8) ^ 7310579611546251107) | (getn(w, at + 8, 1) ^ 100)) == 0
    if kind == 1:
        return size == 8 and ((getn(w, at + 0, 8) ^ 7234316402526741345)) == 0
    return False
