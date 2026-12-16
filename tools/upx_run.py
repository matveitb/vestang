#!/usr/bin/env python3
"""Полный прогон заглушки UPX (x86-32) до точки входа программы (OEP).

В отличие от upx_emu.py (стоп на первом вызове API), здесь импорты разрешаются
фальшивыми LoadLibraryA/GetProcAddress/VirtualProtect, и прогон идёт до прыжка
в распакованный код. Сообщает OEP и адрес инструкции, которая туда прыгает,
и может сбросить образ памяти в момент входа.

    upx_run.py <exe> [дамп.bin]
"""
import sys, struct, pefile
from unicorn import *
from unicorn.x86_const import *
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

def run(path, extra_sections=True):
    pe = pefile.PE(path); raw = open(path, 'rb').read()
    base = pe.OPTIONAL_HEADER.ImageBase
    size = (pe.OPTIONAL_HEADER.SizeOfImage + 0xFFF) & ~0xFFF
    uc = Uc(UC_ARCH_X86, UC_MODE_32)
    uc.mem_map(base, size)
    uc.mem_write(base, raw[:pe.OPTIONAL_HEADER.SizeOfHeaders])
    for s in pe.sections:
        uc.mem_write(base + s.VirtualAddress, raw[s.PointerToRawData:s.PointerToRawData + s.SizeOfRawData])
    STACK, API, PROC = 0x00100000, 0x70000000, 0x71000000
    uc.mem_map(STACK - 0x40000, 0x40000); uc.mem_map(API, 0x10000); uc.mem_map(PROC, 0x100000)
    uc.reg_write(UC_X86_REG_ESP, STACK - 0x1000)
    names = {}
    for e in pe.DIRECTORY_ENTRY_IMPORT:
        for k, imp in enumerate(e.imports):
            fake = API + 0x10 * len(names)
            names[fake] = (imp.name or b'?').decode()
            uc.mem_write(imp.address, struct.pack('<I', fake))
    # программа распаковывается и в UPX0, и в начало адресов UPX1; заглушка живёт
    # в самом конце UPX1, у своей точки входа. Вход в программу = первый блок ниже заглушки.
    ep = base + pe.OPTIONAL_HEADER.AddressOfEntryPoint
    lo, hi = base + pe.sections[0].VirtualAddress, (ep & ~0xFFF) - 0x1000
    st = {'prev': None, 'cur': None, 'oep': None, 'procs': 0, 'why': None}
    def arg(i): return struct.unpack('<I', uc.mem_read(uc.reg_read(UC_X86_REG_ESP) + 4 + 4 * i, 4))[0]
    def stdret(n, val):
        esp = uc.reg_read(UC_X86_REG_ESP)
        ra = struct.unpack('<I', uc.mem_read(esp, 4))[0]
        uc.reg_write(UC_X86_REG_ESP, esp + 4 + 4 * n); uc.reg_write(UC_X86_REG_EAX, val); uc.reg_write(UC_X86_REG_EIP, ra)
    def on_api(uc, addr, size, ud):
        n = names.get(addr)
        if n == 'LoadLibraryA': stdret(1, 0x7FF00000)
        elif n == 'GetProcAddress':
            st['procs'] += 1; stdret(2, PROC + 0x10 * st['procs'])
        elif n == 'VirtualProtect':
            if arg(3): uc.mem_write(arg(3), struct.pack('<I', 0x40))
            stdret(4, 1)
        else:
            st['why'] = f'неожиданный вызов API {n}'; uc.emu_stop()
    uc.hook_add(UC_HOOK_CODE, on_api, begin=API, end=API + 0xFFFF)
    def on_block(uc, addr, size, ud):
        if lo <= addr < hi:
            st['oep'] = addr; uc.emu_stop(); return
        st['prev'], st['cur'] = st['cur'], (addr, size)
    uc.hook_add(UC_HOOK_BLOCK, on_block)
    try:
        uc.emu_start(ep, 0, count=500_000_000)
    except UcError as e:
        st['why'] = st['why'] or f'{e} @ {uc.reg_read(UC_X86_REG_EIP):08X}'
    # инструкция-прыжок в OEP — последняя в последнем блоке заглушки
    jmp = None
    if st['cur']:
        a, n = st['cur']
        for ins in Cs(CS_ARCH_X86, CS_MODE_32).disasm(bytes(uc.mem_read(a, n)), a):
            jmp = ins
    return uc, base, size, st, jmp, st['procs']

if __name__ == '__main__':
    uc, base, size, st, jmp, procs = run(sys.argv[1])
    if st['oep']:
        print(f"OEP {st['oep']:08X}; разрешено импортов: {procs}")
        print(f'прыжок в OEP: {jmp.address:08X}  {jmp.mnemonic} {jmp.op_str}  ({jmp.bytes.hex(" ").upper()})')
    else:
        print('OEP не достигнут:', st['why'])
    if len(sys.argv) > 2:
        open(sys.argv[2], 'wb').write(bytes(uc.mem_read(base, size)))
        print('образ в момент входа сброшен:', sys.argv[2])
