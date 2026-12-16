#!/usr/bin/env python3
"""Предсказать, склеит ли DoubleJ7 (by DiK, 2006) прошивку Январь 7.2, и почему нет.

Логика восстановлена из DoubleJ7.exe (процедура склейки 0x510C54, поиск
сигнатур 0x515DE0, поиск места 0x515C94). Программа ищет в прошивке точные
байтовые сигнатуры 8051-кода, первое вхождение, без масок:

  перехват №1 (вызов функции на старте):
      A = 75 61 55 02               MOV 61h,#55h ; LJMP ...      (classika)
      B = E4 F6 F5 61 D3 40 03 02   CLR A ; MOV @R0,A ; MOV 61h,A ; SETB C ; JC +3 ; LJMP
      сначала A, при неудаче B; ни один не найден -> прошивка «повреждена»
  перехват №2:
      90 F9 C2 E0 54 FE 30          MOV DPTR,#F9C2h ; MOVX A,@DPTR ; ANL A,#FEh ; JNB
  обязательная:
      F8 2E F8 62 F8 74 F8 F8

Адрес перенаправляемого операнда LCALL = начало + длина + 1 + поправка
(поправка 2 для перехвата №1, 5 для №2) — так программа считает от FilePos.
Место под код: первый из E320/E440/E5A0/ECC0/F910, где 0x86 байт — нули.

    doublej7_check.py <прошивка.bin> [вторая.bin]
"""
import sys

HOOK1 = [('A', bytes.fromhex('75615502'), 2), ('B', bytes.fromhex('E4F6F561D3400302'), 2)]
HOOK2 = (bytes.fromhex('90F9C2E054FE30'), 5)
MUST = bytes.fromhex('F82EF862F874F8F8')
SPACE = [0xE320, 0xE440, 0xE5A0, 0xECC0, 0xF910]
SPACE_LEN = 0x86

def search(d, pat):
    """Копия матчера DoubleJ7: наивный, при несовпадении откат на 0. Начало вхождения или -1."""
    n, k = len(pat), 0
    for pos, b in enumerate(d[:0x10000]):
        if k == n:
            return pos - n
        if pat[k] == b:
            k += 1
        else:
            k = 1 if pat[0] == b else 0
    return len(d) - n if k == n else -1

def operand(start, pat, add):
    return start + len(pat) + 1 + add

def check(d):
    rep, ok = {}, True
    h1 = None
    for name, pat, add in HOOK1:
        s = search(d, pat)
        if s >= 0:
            h1 = (name, s, operand(s, pat, add)); break
    rep['hook1'] = h1
    ok &= h1 is not None
    s = search(d, HOOK2[0])
    rep['hook2'] = (s, operand(s, *HOOK2)) if s >= 0 else None
    ok &= s >= 0
    rep['must'] = search(d, MUST)
    ok &= rep['must'] >= 0
    rep['free'] = [a for a in SPACE if not any(d[a:a+SPACE_LEN])]
    return ok, rep

def show(path, d):
    ok, r = check(d)
    print(f'{path}')
    if r['hook1']:
        name, s, op = r['hook1']
        tgt = (d[op] << 8) | d[op+1]
        print(f'   перехват №1: якорь {name} @{s:04X} -> операнд @{op:04X} (сейчас LCALL {tgt:04X})')
    else:
        print('   перехват №1: НЕ НАЙДЕН — ни A (75 61 55 02), ни B (E4 F6 F5 61 D3 40 03 02)')
        print('                DoubleJ7 скажет: «Ошибка в прошивки №1. Возможно она повреждена.»')
    if r['hook2']:
        s, op = r['hook2']
        print(f'   перехват №2: якорь @{s:04X} -> операнд @{op:04X} (сейчас LCALL {(d[op] << 8) | d[op+1]:04X})')
    else:
        print('   перехват №2: НЕ НАЙДЕН')
    print(f'   обязательная F8 2E F8 62…: {"@%04X" % r["must"] if r["must"] >= 0 else "НЕ НАЙДЕНА"}')
    print(f'   свободные кандидаты места: {" ".join("%04X" % a for a in r["free"]) or "нет"}')
    print(f'   итог: {"примет" if ok else "НЕ примет"}')
    return ok, r

if __name__ == '__main__':
    datas = [(p, open(p, 'rb').read()) for p in sys.argv[1:]]
    res = [show(p, d) for p, d in datas]
    if len(res) == 2:
        (o1, r1), (o2, r2) = res
        if o1 and o2:
            same = r1['hook1'][2] == r2['hook1'][2] and r1['hook2'][1] == r2['hook2'][1]
            common = [a for a in r1['free'] if a in r2['free']]
            print(f'пара: смещения перехватов {"совпадают" if same else "РАЗНЫЕ (нужна галка «разное ПО»)"}, '
                  f'место: {"%04X" % common[0] if common else "НЕТ общего"}')
