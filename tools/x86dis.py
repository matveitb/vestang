#!/usr/bin/env python3
"""x86-32 дизассемблер по дампу образа (raw == virtual), база 0x400000."""
import sys, struct
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
BASE = 0x400000
d = open(sys.argv[1], 'rb').read()
start, ln = int(sys.argv[2], 16), int(sys.argv[3], 16)
md = Cs(CS_ARCH_X86, CS_MODE_32)
for ins in md.disasm(d[start:start+ln], BASE + start):
    note = ''
    for tok in ins.op_str.replace(',', ' ').replace('[', ' ').replace(']', ' ').split():
        if tok.startswith('0x'):
            try: v = int(tok, 16)
            except ValueError: continue
            if 0x510000 <= v < 0x518000:
                o = v - BASE
                if d[o-8:o-4] == b'\xFF\xFF\xFF\xFF':
                    ln2 = struct.unpack_from('<I', d, o-4)[0]
                    s = d[o:o+min(ln2, 60)].decode('cp1251', 'replace').replace('\r\n', ' ')
                    note = f'   ; "{s}"'
    print(f'{ins.address:08X}  {ins.mnemonic:<6} {ins.op_str}{note}')
