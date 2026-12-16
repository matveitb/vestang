#!/usr/bin/env python3
"""Check and glue two Январь 7.2 firmwares into a 128 KB dual-mode image.

Plain concatenation: file1 -> lower 64K (FAh.0 = 0), file2 -> upper 64K.
Intended for firmwares that carry their own pin-57 bank switch (j7es/j7esa:
MOV A,FAh ; MOV C,ACC.4 ...), where no DoubleJ7 insert is needed.

usage: j7_dual.py f1.bin f2.bin [-o out.bin] [--wdt-fix] [--force]

--wdt-fix  also call the native switch on a watchdog reset (one byte per half:
           the WDT branch `LJMP <after LCALL switch>` is aimed at the LCALL).
"""
import argparse
import sys

CAL = (0x5E00, 0x8000)          # calibration area (flags 5Exx/5Fxx, tables 6000..7FFF)
CS_BYTES = {0xFFFA, 0xFFFB, 0xFFFE, 0xFFFF}
SWITCH_SIG = bytes.fromhex('E5FAA2E4')   # MOV A,FAh ; MOV C,ACC.4  (read pin 57)


def cs_calc(d):
    s = sum(b for i, b in enumerate(d) if i not in CS_BYTES)
    return (s + 0x1FE) & 0xFFFF


def cs_ok(d):
    cs = cs_calc(d)
    return d[0xFFFE] | d[0xFFFF] << 8 == cs and d[0xFFFA] | d[0xFFFB] << 8 == cs ^ 0xFFFF


def cs_fix(d):
    cs = cs_calc(d)
    d[0xFFFE], d[0xFFFF] = cs & 0xFF, cs >> 8
    n = cs ^ 0xFFFF
    d[0xFFFA], d[0xFFFB] = n & 0xFF, n >> 8


def find_switch(d):
    """Return (switch_entry, lcall_addr, wdt_ljmp_addr or None) or None."""
    i = d.find(SWITCH_SIG)
    while i >= 0:
        call = bytes([0x12, i >> 8, i & 0xFF])
        lc = d.find(call)
        if lc >= 0:
            after = lc + 3
            # j7esa: CLR IE.7 ; MOV A,A9h ; JNB ACC.6,+3 ; LJMP <after LCALL switch>
            pat = bytes.fromhex('C2AFE5A930E603') + bytes([0x02, after >> 8, after & 0xFF])
            j = d.find(pat)
            return i, lc, (j + 7 if j >= 0 else None)
        i = d.find(SWITCH_SIG, i + 1)
    return None


def ranges(idx):
    out = []
    for a in idx:
        if out and a == out[-1][1] + 1:
            out[-1][1] = a
        else:
            out.append([a, a])
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('f1')
    ap.add_argument('f2')
    ap.add_argument('-o', '--out')
    ap.add_argument('--wdt-fix', action='store_true')
    ap.add_argument('--force', action='store_true', help='write even if checks failed')
    a = ap.parse_args()

    fw = []
    for fn in (a.f1, a.f2):
        d = bytearray(open(fn, 'rb').read())
        if len(d) != 0x10000:
            sys.exit(f'{fn}: size {len(d):#x}, need 0x10000')
        fw.append(d)

    bad = False
    for n, (fn, d) in enumerate(zip((a.f1, a.f2), fw), 1):
        sw = find_switch(d)
        print(f'#{n} {fn}: checksum {"OK" if cs_ok(d) else "BAD"}, '
              f'"J7.2" at 6009: {"yes" if d[0x6009:0x600D] == b"J7.2" else "no"}, '
              f'pin-57 switch: ' + (f'{sw[0]:04X} (LCALL at {sw[1]:04X}, WDT branch '
                                    + (f'{sw[2]:04X})' if sw[2] is not None else 'not recognised)') if sw else 'NOT FOUND'))
        if not sw:
            bad = True

    diff = [i for i in range(0x10000) if fw[0][i] != fw[1][i] and i not in CS_BYTES]
    code = [i for i in diff if not CAL[0] <= i < CAL[1]]
    print(f'differences: {len(diff)} bytes, outside calibration {CAL[0]:04X}..{CAL[1]-1:04X}: {len(code)}')
    for s, e in ranges(code)[:20]:
        print(f'  code differs {s:04X}..{e:04X}')
    if code:
        bad = True
        print('!! software differs: a live bank switch returns into foreign code')
    if not diff:
        print('!! files are identical apart from checksum: CombiLoader will see a single-mode image')

    if a.wdt_fix:
        for d in fw:
            sw = find_switch(d)
            if not sw or sw[2] is None:
                sys.exit('--wdt-fix: j7esa-style WDT branch not found')
            entry, lc, wj = sw
            assert d[wj] == 0x02
            d[wj + 1], d[wj + 2] = lc >> 8, lc & 0xFF
            cs_fix(d)
            print(f'wdt-fix: {wj:04X} LJMP {lc + 3:04X} -> LJMP {lc:04X}, checksum {d[0xFFFE] | d[0xFFFF] << 8:04X}')

    for d in fw:
        if not cs_ok(d):
            cs_fix(d)
            print('checksum recalculated')

    if a.out:
        if bad and not a.force:
            sys.exit('not written: fix the problems above first (or --force)')
        open(a.out, 'wb').write(fw[0] + fw[1])
        print(f'written {a.out}: pin 57 grounded -> #1 (lower half), open -> #2 (upper half)')


if __name__ == '__main__':
    main()
