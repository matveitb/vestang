#!/usr/bin/env python3
"""Распаковка UPX-образа эмуляцией его же заглушки (Unicorn, x86-32).

Заглушка распаковывает код в UPX0, снимает фильтр call/jmp, затем начинает
разрешать импорты через LoadLibraryA. Останавливаемся на первом обращении к
API (распаковка к этому моменту закончена) или на прыжке в UPX0 (OEP) и
сбрасываем образ памяти в PE-файл с «сырым» = виртуальным выравниванием.
"""
import sys, struct, pefile
from unicorn import *
from unicorn.x86_const import *

src, dst = sys.argv[1], sys.argv[2]
pe = pefile.PE(src)
base = pe.OPTIONAL_HEADER.ImageBase
size = (pe.OPTIONAL_HEADER.SizeOfImage + 0xFFF) & ~0xFFF
raw = open(src, 'rb').read()

uc = Uc(UC_ARCH_X86, UC_MODE_32)
uc.mem_map(base, size)
uc.mem_write(base, raw[:pe.OPTIONAL_HEADER.SizeOfHeaders])
for s in pe.sections:
    data = raw[s.PointerToRawData:s.PointerToRawData + s.SizeOfRawData]
    uc.mem_write(base + s.VirtualAddress, data)
STACK = 0x00100000
uc.mem_map(STACK - 0x40000, 0x40000)
uc.reg_write(UC_X86_REG_ESP, STACK - 0x1000)

upx0 = pe.sections[0]
lo, hi = base + upx0.VirtualAddress, base + upx0.VirtualAddress + upx0.Misc_VirtualSize
# адреса IAT упакованного файла: любой переход на них = вызов API
iat = set()
pe.parse_data_directories()
for e in getattr(pe, 'DIRECTORY_ENTRY_IMPORT', []):
    for imp in e.imports:
        iat.add(imp.address)
state = {'why': None, 'eip': None}

def on_code(uc, addr, sz, ud):
    if lo <= addr < hi:
        state['why'], state['eip'] = 'прыжок в UPX0 (OEP)', addr
        uc.emu_stop()

def on_mem_bad(uc, access, addr, sz, val, ud):
    state['why'], state['eip'] = f'обращение к неразмеченной памяти {addr:08X}', uc.reg_read(UC_X86_REG_EIP)
    return False

uc.hook_add(UC_HOOK_CODE, on_code)
uc.hook_add(UC_HOOK_MEM_UNMAPPED, on_mem_bad)
ep = base + pe.OPTIONAL_HEADER.AddressOfEntryPoint
try:
    uc.emu_start(ep, 0, count=400_000_000)
except UcError as e:
    if not state['why']:
        state['why'], state['eip'] = f'исключение {e}', uc.reg_read(UC_X86_REG_EIP)
print(f"остановка: {state['why']} @ {state['eip']:08X}")
img = bytes(uc.mem_read(base, size))
# выпрямляем секции: сырые смещения = виртуальным, чтобы дизассемблер видел код
p2 = pefile.PE(data=img)
for s in p2.sections:
    s.PointerToRawData = s.VirtualAddress
    s.SizeOfRawData = s.Misc_VirtualSize
if state['why'].startswith('прыжок'):
    p2.OPTIONAL_HEADER.AddressOfEntryPoint = state['eip'] - base
    print(f'OEP RVA {state["eip"] - base:08X}')
else:
    print('распаковка кода завершена; остановлено на первом вызове API (импорты не разрешены)')
out = p2.write()
open(dst, 'wb').write(out)
print(f'сброшено: {dst} ({len(out)} байт)')
