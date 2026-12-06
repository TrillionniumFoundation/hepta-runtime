# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Original function cases; every fixture is a real, private ordinary file tree."""

def stat(birth=b'1234567',separator=b' ',comm=b'identity'):
    return b'123 ('+comm+b')'+separator+separator.join([b'S']+[b'0']*18+[birth])+b' 0 0\n'

def cases():
    rows=[]
    def add(name,**values):
        rows.append(dict(id=name,stat=stat(),argv=b'fixture\0arg\xff\0',stat_kind='file',exe_kind='symlink',cmdline_kind='file',**values))
    def changed(name,**values):
        row=dict(id=name,stat=stat(),argv=b'fixture\0arg\xff\0',stat_kind='file',exe_kind='symlink',cmdline_kind='file')
        row.update(values);rows.append(row)
    add('ordinary')
    for birth in (b'0',b'1',b'18446744073709551615',b'+18446744073709551615',b'000000000000000000000000000000000000000000001',
            b'+',b'-',b'-1',b'++1',b'12x',b'1\0',b'18446744073709551616',b'184467440737095516150',
            b'18446744073709551615x',b'184467440737095516150x',b'1844674407370955161x',b'\xc3\xa9'):
        changed('birth-'+birth.hex(),stat=stat(birth))
    for sep in (b' ',b'\t',b'\n',b'\x0c',b'\r',b'\x0b',b'\t \r\n\x0c'):
        changed('separator-'+sep.hex(),stat=stat(separator=sep))
    for name,data in (('empty',b''),('no-delimiter',b'1 (invalid'),('no-birth',b'1 (name) S 0 0'),
            ('only-delimiter',b')'),('invalid-utf8-before',b'\xff'+stat()),('invalid-utf8-after',stat()+b'\xfe'),
            ('nul-comm',stat(comm=b'name\0inside')),('nested-delimiter',stat(comm=b'one) two) three')),
            ('trailing-unterminated',stat().rstrip()),('extra-tail-delimiter',stat()+b')')):
        changed(name,stat=data)
    for n in (1,31,32,33,8191,8192,8193,65536,262144):
        changed('large-comm-'+str(n),stat=stat(comm=b'x'*n))
    for n in (0,1,31,32,33,8191,8192,8193,65536,1048576):
        changed('argv-'+str(n),argv=(b'\0\xff\x00\xe2\x98\x83abc'*(n//9+1))[:n])
    for label,field,value in (('missing-stat','stat_kind','missing'),('stat-directory','stat_kind','directory'),
            ('stat-link','stat_kind','symlink'),('stat-broken-link','stat_kind','broken'),
            ('missing-exe','exe_kind','missing'),('exe-directory','exe_kind','directory'),
            ('exe-regular','exe_kind','file'),('exe-broken-link','exe_kind','broken'),
            ('missing-cmdline','cmdline_kind','missing'),('cmdline-directory','cmdline_kind','directory'),
            ('cmdline-link','cmdline_kind','symlink'),('cmdline-broken-link','cmdline_kind','broken')):
        changed(label,**{field:value})
    return rows
