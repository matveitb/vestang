#!/usr/bin/env python3
"""Дизассемблер 8051 (Январь 7.2 и прочие MCS-51 блоки).

    dis8051.py <файл> <адрес> [длина]
"""
import sys

R = [f'R{i}' for i in range(8)]
SFR = {0x80:'P0',0x81:'SP',0x82:'DPL',0x83:'DPH',0x87:'PCON',0x88:'TCON',0x89:'TMOD',
       0x8A:'TL0',0x8B:'TL1',0x8C:'TH0',0x8D:'TH1',0x90:'P1',0x98:'SCON',0x99:'SBUF',
       0xA0:'P2',0xA8:'IE',0xB0:'P3',0xB8:'IP',0xD0:'PSW',0xE0:'ACC',0xF0:'B'}
def dname(a): return SFR.get(a, f'{a:02X}h')
def bname(b):
    if b < 0x80: return f'{0x20 + (b >> 3):02X}h.{b & 7}'
    base = b & 0xF8
    return f'{SFR.get(base, f"{base:02X}h")}.{b & 7}'

def one(d, pc):
    """Вернуть (длина, текст, цель_перехода|None)."""
    o = d[pc]; b1 = d[pc+1] if pc+1 < len(d) else 0; b2 = d[pc+2] if pc+2 < len(d) else 0
    rel = lambda off, n: (pc + n + (off - 256 if off > 127 else off)) & 0xFFFF
    lo = o & 0x0F; hi = o >> 4
    # однотипные группы
    if lo >= 8:
        r = R[lo - 8]
        tbl = {0x0:('INC',r),0x1:('DEC',r),0x2:('ADD',f'A,{r}'),0x3:('ADDC',f'A,{r}'),
               0x4:('ORL',f'A,{r}'),0x5:('ANL',f'A,{r}'),0x6:('XRL',f'A,{r}'),
               0x9:('SUBB',f'A,{r}'),0xC:('XCH',f'A,{r}'),0xE:('MOV',f'A,{r}'),0xF:('MOV',f'{r},A')}
        if hi in tbl: m, a = tbl[hi]; return 1, f'{m:<6}{a}', None
        if hi == 0x7: return 2, f'MOV   {r},#{b1:02X}h', None
        if hi == 0x8: return 2, f'MOV   {dname(b1)},{r}', None
        if hi == 0xA: return 2, f'MOV   {r},{dname(b1)}', None
        if hi == 0xB: t = rel(b2, 3); return 3, f'CJNE  {r},#{b1:02X}h,{t:04X}h', t
        if hi == 0xD: t = rel(b1, 2); return 2, f'DJNZ  {r},{t:04X}h', t
    if lo in (6, 7):
        r = f'@R{lo - 6}'
        tbl = {0x0:('INC',r),0x1:('DEC',r),0x2:('ADD',f'A,{r}'),0x3:('ADDC',f'A,{r}'),
               0x4:('ORL',f'A,{r}'),0x5:('ANL',f'A,{r}'),0x6:('XRL',f'A,{r}'),
               0x9:('SUBB',f'A,{r}'),0xC:('XCH',f'A,{r}'),0xD:('XCHD',f'A,{r}'),
               0xE:('MOV',f'A,{r}'),0xF:('MOV',f'{r},A')}
        if hi in tbl: m, a = tbl[hi]; return 1, f'{m:<6}{a}', None
        if hi == 0x7: return 2, f'MOV   {r},#{b1:02X}h', None
        if hi == 0x8: return 2, f'MOV   {dname(b1)},{r}', None
        if hi == 0xA: return 2, f'MOV   {r},{dname(b1)}', None
        if hi == 0xB: t = rel(b2, 3); return 3, f'CJNE  {r},#{b1:02X}h,{t:04X}h', t
    if lo == 1:   # AJMP / ACALL
        t = ((pc + 2) & 0xF800) | ((o >> 5) << 8) | b1
        return 2, f'{"ACALL" if o & 0x10 else "AJMP":<6}{t:04X}h', t
    T = {
     0x00:(1,'NOP'),0x02:(3,'LJMP {a16}'),0x03:(1,'RR    A'),0x04:(1,'INC   A'),0x05:(2,'INC   {d1}'),
     0x10:(3,'JBC   {b1},{r3}'),0x12:(3,'LCALL {a16}'),0x13:(1,'RRC   A'),0x14:(1,'DEC   A'),0x15:(2,'DEC   {d1}'),
     0x20:(3,'JB    {b1},{r3}'),0x22:(1,'RET'),0x23:(1,'RL    A'),0x24:(2,'ADD   A,#{i1}'),0x25:(2,'ADD   A,{d1}'),
     0x30:(3,'JNB   {b1},{r3}'),0x32:(1,'RETI'),0x33:(1,'RLC   A'),0x34:(2,'ADDC  A,#{i1}'),0x35:(2,'ADDC  A,{d1}'),
     0x40:(2,'JC    {r2}'),0x42:(2,'ORL   {d1},A'),0x43:(3,'ORL   {d1},#{i2}'),0x44:(2,'ORL   A,#{i1}'),0x45:(2,'ORL   A,{d1}'),
     0x50:(2,'JNC   {r2}'),0x52:(2,'ANL   {d1},A'),0x53:(3,'ANL   {d1},#{i2}'),0x54:(2,'ANL   A,#{i1}'),0x55:(2,'ANL   A,{d1}'),
     0x60:(2,'JZ    {r2}'),0x62:(2,'XRL   {d1},A'),0x63:(3,'XRL   {d1},#{i2}'),0x64:(2,'XRL   A,#{i1}'),0x65:(2,'XRL   A,{d1}'),
     0x70:(2,'JNZ   {r2}'),0x72:(2,'ORL   C,{b1}'),0x73:(1,'JMP   @A+DPTR'),0x74:(2,'MOV   A,#{i1}'),0x75:(3,'MOV   {d1},#{i2}'),
     0x80:(2,'SJMP  {r2}'),0x82:(2,'ANL   C,{b1}'),0x83:(1,'MOVC  A,@A+PC'),0x84:(1,'DIV   AB'),0x85:(3,'MOV   {d2},{d1}'),
     0x90:(3,'MOV   DPTR,#{a16}'),0x92:(2,'MOV   {b1},C'),0x93:(1,'MOVC  A,@A+DPTR'),0x94:(2,'SUBB  A,#{i1}'),0x95:(2,'SUBB  A,{d1}'),
     0xA0:(2,'ORL   C,/{b1}'),0xA2:(2,'MOV   C,{b1}'),0xA3:(1,'INC   DPTR'),0xA4:(1,'MUL   AB'),0xA5:(1,'DB    A5h'),
     0xB0:(2,'ANL   C,/{b1}'),0xB2:(2,'CPL   {b1}'),0xB3:(1,'CPL   C'),0xB4:(3,'CJNE  A,#{i1},{r3}'),0xB5:(3,'CJNE  A,{d1},{r3}'),
     0xC0:(2,'PUSH  {d1}'),0xC2:(2,'CLR   {b1}'),0xC3:(1,'CLR   C'),0xC4:(1,'SWAP  A'),0xC5:(2,'XCH   A,{d1}'),
     0xD0:(2,'POP   {d1}'),0xD2:(2,'SETB  {b1}'),0xD3:(1,'SETB  C'),0xD4:(1,'DA    A'),0xD5:(3,'DJNZ  {d1},{r3}'),
     0xE0:(1,'MOVX  A,@DPTR'),0xE2:(1,'MOVX  A,@R0'),0xE3:(1,'MOVX  A,@R1'),0xE4:(1,'CLR   A'),0xE5:(2,'MOV   A,{d1}'),
     0xF0:(1,'MOVX  @DPTR,A'),0xF2:(1,'MOVX  @R0,A'),0xF3:(1,'MOVX  @R1,A'),0xF4:(1,'CPL   A'),0xF5:(2,'MOV   {d1},A'),
    }
    n, f = T[o]
    a16 = (b1 << 8) | b2
    r2 = rel(b1, 2); r3 = rel(b2, 3)
    txt = f.format(a16=f'{a16:04X}h', d1=dname(b1), d2=dname(b2), b1=bname(b1),
                   i1=f'{b1:02X}h', i2=f'{b2:02X}h', r2=f'{r2:04X}h', r3=f'{r3:04X}h')
    tgt = a16 if o in (0x02, 0x12) else (r2 if '{r2}' in f else (r3 if '{r3}' in f else None))
    return n, txt, tgt

def disasm(d, start, ln):
    pc = start
    while pc < min(start + ln, len(d)):
        n, txt, _ = one(d, pc)
        print(f'  {pc:04X}  {d[pc:pc+n].hex(" ").upper():<9} {txt}')
        pc += n

if __name__ == '__main__':
    d = open(sys.argv[1], 'rb').read()
    disasm(d, int(sys.argv[2], 16), int(sys.argv[3], 16) if len(sys.argv) > 3 else 0x40)
