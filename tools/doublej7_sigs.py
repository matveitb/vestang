#!/usr/bin/env python3
"""Вытащить сигнатуры, которые DoubleJ7.exe ищет в прошивке (из распакованного дампа).

Образец собирается побайтно: mov byte ptr [esi+k], imm (esi = буфер 0x51F78C);
длина — mov ecx, N либо глобальная [0x51F38C]. Запуск: doublej7_sigs.py <дамп.exe> 510C54 5118B0
"""
import sys, re, json
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
d = open(sys.argv[1], 'rb').read(); BASE = 0x400000
lo, hi = int(sys.argv[2], 16), int(sys.argv[3], 16)
md = Cs(CS_ARCH_X86, CS_MODE_32)
STR = {0x512D80: 'prosh1', 0x512D94: 'prosh2'}
w = re.compile(r'byte ptr \[esi(?: \+ (0x[0-9a-f]+|\d+))?\], (0x[0-9a-f]+|\d+)$')
buf, glen, ecx, fname, out = {}, None, None, None, []
for ins in md.disasm(d[lo - BASE:hi - BASE], lo):
    m, op = ins.mnemonic, ins.op_str
    if m == 'mov':
        mm = w.match(op)
        if mm:
            buf[int(mm.group(1), 0) if mm.group(1) else 0] = int(mm.group(2), 0) & 0xFF
        elif op.startswith('dword ptr [0x51f38c], '):
            v = op.split(', ')[1]
            try: glen = int(v, 0)
            except ValueError: glen = 'рег:' + v   # длина вычисляется в рантайме
        elif op == 'ecx, dword ptr [0x51f38c]':
            ecx = glen
        elif re.match(r'ecx, (0x[0-9a-f]+|\d+)$', op):
            v = int(op.split(', ')[1], 0)
            if v in STR: fname = STR[v]
            else: ecx = v
    if m == 'call' and op == '0x515de0':
        n = ecx if isinstance(ecx, int) else max(buf) + 1
        out.append({'call': f'{ins.address:08X}', 'file': fname, 'len': ecx,
                    'pat': bytes(buf.get(i, 0) for i in range(n)).hex(' ').upper()})
print(json.dumps(out, ensure_ascii=False, indent=1))
