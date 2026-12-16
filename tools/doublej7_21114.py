#!/usr/bin/env python3
"""Доработка DoubleJ7: поддержка прошивок Январь 7.2 с кодом старта как в 21114.

DoubleJ7 ищет точку перехвата №1 по шаблонам A (75 61 55 02) и B
(E4 F6 F5 61 D3 40 03 02). В 21114 нет ни того, ни другого: там
`CLR A; MOV @R0,A; LCALL E80F` и сразу инициализация `MOV 86h,#E2h; SETB IE.6 ...`.

Добавляется третий вариант C — только если не нашлись ни A, ни B:
    C1 = E4 F6 12                      CLR A ; MOV @R0,A ; LCALL
    C2 = 75 86 E2 D2 AE D2 BE C2 AF    MOV 86h,#E2h ; SETB IE.6 ; SETB IP.6 ; CLR IE.7
Принимается, только если C2 начинается ровно через 5 байт после C1
(то есть C2 идёт сразу за этим LCALL). Операнд перехвата = начало C1 + 3.
Поиск — штатной функцией программы 0x515DE0, по тому же файлу, что для B.

Врезки:
    0x511008  вместо «флаг №1 := 0»       -> jmp CAVE1
    0x5110B6  вместо «A/B для №2 не найдены» -> jmp CAVE2
Код врезок живёт в новой секции по адресу 0x576000.

    doublej7_21114.py patch <out.json>                  правки для эмулятора
    doublej7_21114.py build <DoubleJ7.exe> <out.exe>    собрать доработанный exe
"""
import sys, json, struct
from keystone import Ks, KS_ARCH_X86, KS_MODE_32

CAVE = 0x576000
SEARCH = 0x515DE0
FOUND, OK1, LEN, PAT = 0x51F3A0, 0x51F39E, 0x51F38C, 'esi'
C1 = bytes.fromhex('E4F612')
C2 = bytes.fromhex('7586E2D2AED2BEC2AF')

def put(pat):
    return '\n'.join(f'    mov byte ptr [esi+{i}], {b:#04x}' for i, b in enumerate(pat))

def search(pat, fname_local):
    return f'''{put(pat)}
    mov dword ptr [{LEN:#x}], {len(pat)}
    push esi
    push 0x31
    mov edx, dword ptr [ebp-{fname_local:#x}]
    mov ecx, {len(pat)}
    mov eax, ebx
    call {SEARCH:#x}'''

def cave_body(tag, fname_local, store, on_ok, on_fail):
    # Возврат search(): FilePos = начало + длина + 1. Отсюда:
    #   r1 = s1 + 4, r2 = s2 + 10;  s2 == s1 + 5  <=>  r2 == r1 + 11;  операнд = s1 + 3 = r1 - 1
    return f'''
{search(C1, fname_local)}
    cmp byte ptr [{FOUND:#x}], 0
    je {tag}_fail
    push eax
{search(C2, fname_local)}
    pop ecx
    cmp byte ptr [{FOUND:#x}], 0
    je {tag}_fail
    lea edx, [ecx+11]
    cmp eax, edx
    jne {tag}_fail
    lea eax, [ecx-1]
    mov dword ptr [{store}], eax
    mov byte ptr [{FOUND:#x}], 1
    {on_ok}
{tag}_fail:
    mov byte ptr [{FOUND:#x}], 0
    {on_fail}'''

ASM = f'''
cave1:
{cave_body('c1', 0x24, 'edi', 'jmp 0x51100F', f'mov byte ptr [{OK1:#x}], 0' + chr(10) + '    jmp 0x51100F')}
cave2:
    cmp byte ptr [{FOUND:#x}], 0
    jne 0x5110BF
{cave_body('c2', 0x2C, '0x51F9BC', 'jmp 0x5110BF', 'jmp 0x5110D8')}
'''

def assemble():
    ks = Ks(KS_ARCH_X86, KS_MODE_32)
    code, _ = ks.asm(ASM, CAVE)
    code = bytes(code)
    # адрес cave2: собираем отдельно часть до метки, чтобы узнать смещение
    pre, _ = ks.asm(ASM.split('cave2:')[0], CAVE)
    cave2 = CAVE + len(pre)
    j1, _ = ks.asm(f'jmp {CAVE:#x}', 0x511008)
    j2, _ = ks.asm(f'jmp {cave2:#x}', 0x5110B6)
    return {
        0x511008: bytes(j1) + b'\x90' * (7 - len(j1)),
        0x5110B6: bytes(j2) + b'\x90' * (9 - len(j2)),
        CAVE: code,
    }, cave2

# --- сборка exe: программа остаётся упакованной UPX, добавляется секция .dj7 ---
ORIG_SHA256 = '988134ba1093a065e1a0bfb4cd78b0699a684c483f9f5433401f04cf171508f3'
OEP = 0x517790              # главный блок Delphi
STUB_JMP_VA = 0x55FC03      # jmp OEP в конце заглушки UPX
STUB_JMP = bytes.fromhex('E9887BFBFF')
LOADER = CAVE + 0x180       # загрузчик врезок в той же секции

def loader_code(patches):
    """Дописать врезки в распакованный код и уйти в OEP. Регистры не трогаются."""
    lines = []
    for va in (0x511008, 0x5110B6):
        b, o = patches[va], 0
        while o < len(b):
            n = 4 if len(b) - o >= 4 else (2 if len(b) - o >= 2 else 1)
            v = int.from_bytes(b[o:o + n], 'little')
            lines.append(f'mov {({4: "dword", 2: "word", 1: "byte"})[n]} ptr [{va + o:#x}], {v:#x}')
            o += n
    lines.append(f'jmp {OEP:#x}')
    code, _ = Ks(KS_ARCH_X86, KS_MODE_32).asm('\n'.join(lines), LOADER)
    return bytes(code)

def build(src, dst):
    import hashlib, pefile
    d = bytearray(open(src, 'rb').read())
    got = hashlib.sha256(d).hexdigest()
    if got != ORIG_SHA256:
        sys.exit(f'не тот DoubleJ7.exe: sha256 {got}')
    pe = pefile.PE(data=bytes(d))
    patches, _ = assemble()
    jmp_off = pe.get_offset_from_rva(STUB_JMP_VA - pe.OPTIONAL_HEADER.ImageBase)
    if d[jmp_off:jmp_off + 5] != STUB_JMP:
        sys.exit('в заглушке UPX не найден ожидаемый прыжок в OEP')
    last = pe.sections[-1]
    sec_va = pe.OPTIONAL_HEADER.SizeOfImage                  # 0x176000
    assert pe.OPTIONAL_HEADER.ImageBase + sec_va == CAVE
    raw_off = last.PointerToRawData + last.SizeOfRawData
    assert raw_off == len(d), 'у файла есть оверлей'
    raw = bytearray(0x200)
    raw[:len(patches[CAVE])] = patches[CAVE]
    ld = loader_code(patches)
    raw[LOADER - CAVE:LOADER - CAVE + len(ld)] = ld
    assert LOADER - CAVE >= len(patches[CAVE]) and LOADER - CAVE + len(ld) <= len(raw)
    hdr = last.get_file_offset() + 40
    assert not any(d[hdr:hdr + 40]), 'нет места под заголовок секции'
    d[hdr:hdr + 40] = struct.pack('<8sIIIIIIHHI', b'.dj7', 0x1000, sec_va, len(raw), raw_off,
                                  0, 0, 0, 0, 0x60000020)
    fh = pe.FILE_HEADER.get_file_offset()
    struct.pack_into('<H', d, fh + 2, pe.FILE_HEADER.NumberOfSections + 1)
    oh = pe.OPTIONAL_HEADER.get_file_offset()
    struct.pack_into('<I', d, oh + 56, sec_va + 0x1000)      # SizeOfImage
    rel = LOADER - (STUB_JMP_VA + 5)
    d[jmp_off:jmp_off + 5] = b'\xE9' + struct.pack('<i', rel)
    d += raw
    open(dst, 'wb').write(d)
    print(f'собрано: {dst} ({len(d)} байт); секция .dj7 @{CAVE:08X}, загрузчик @{LOADER:08X} ({len(ld)} байт)')

if __name__ == '__main__':
    patches, cave2 = assemble()
    if sys.argv[1] == 'patch':
        json.dump({f'{k:X}': v.hex() for k, v in patches.items()}, open(sys.argv[2], 'w'), indent=1)
        print(f'врезок: {len(patches)}; код {len(patches[CAVE])} байт, cave1 @{CAVE:08X}, cave2 @{cave2:08X}')
    elif sys.argv[1] == 'build':
        build(sys.argv[2], sys.argv[3])
