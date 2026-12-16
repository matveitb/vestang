#!/usr/bin/env python3
"""Прогон настоящей процедуры склейки DoubleJ7 (0x510C54) в эмуляторе.

Исполняется x86-код самой программы из распакованного дампа. Подменяются
только функции Delphi RTL/VCL: файловый ввод-вывод, строки, индикатор,
галки, окна сообщений. Любой вызов в RTL/VCL, который не подменён, —
остановка с ошибкой, чтобы ничего не исполнилось «молча».

    doublej7_emu.py <дамп.exe> <прошивка1> <прошивка2> <выход.bin> [--opt 350=1 ...] [--patch файл.json]
"""
import sys, os, struct, json, argparse, tempfile, shutil
from unicorn import *
from unicorn.x86_const import *

BASE = 0x400000
APPDIR = 'C:\\DJ7'
MAGIC = 0x0FFFFFF0
HEAP, HEAP_SZ = 0x01000000, 0x01000000
STACK, STACK_SZ = 0x00200000, 0x00100000
OBJ, TEB = 0x03000000, 0x04000000

class Glue:
    def __init__(self, image, f1, f2, out, opts, patch=None, answers=None, trace=False):
        self.d = bytearray(open(image, 'rb').read())
        for va, hexbytes in (patch or {}).items():
            b = bytes.fromhex(hexbytes)
            end = va - BASE + len(b)
            if end > len(self.d):          # новая секция за концом образа
                self.d.extend(b'\0' * (((end + 0xFFF) & ~0xFFF) - len(self.d)))
            self.d[va - BASE:end] = b
        self.tmp = tempfile.mkdtemp(prefix='dj7_')
        shutil.copy(f1, os.path.join(self.tmp, 'prosh1.tmp'))
        shutil.copy(f2, os.path.join(self.tmp, 'prosh2.tmp'))
        self.out = out
        self.opts = opts                 # смещение поля формы -> состояние галки
        self.answers = answers or {}     # подстрока вопроса -> модальный результат
        self.msgs, self.files, self.heap = [], {}, HEAP
        self.trace, self.unknown, self.checked_reads = trace, None, set()
        self._setup()

    # ---------- память ----------
    def _setup(self):
        uc = self.uc = Uc(UC_ARCH_X86, UC_MODE_32)
        size = (len(self.d) + 0xFFF) & ~0xFFF
        uc.mem_map(BASE, size); uc.mem_write(BASE, bytes(self.d))
        uc.mem_map(STACK, STACK_SZ); uc.mem_map(HEAP, HEAP_SZ)
        uc.mem_map(OBJ, 0x100000); uc.mem_map(TEB, 0x1000)
        uc.mem_map(MAGIC & ~0xFFF, 0x1000)
        # FS -> заглушка TEB через дескриптор GDT (Delphi ставит SEH-рамки через fs:[0])
        gdt = 0x05000000
        uc.mem_map(gdt, 0x1000)
        def desc(base, limit, access, flags):
            e = (limit & 0xFFFF) | ((base & 0xFFFFFF) << 16) | ((access & 0xFF) << 40) \
                | (((limit >> 16) & 0xF) << 48) | ((flags & 0xF) << 52) | (((base >> 24) & 0xFF) << 56)
            return struct.pack('<Q', e)
        uc.mem_write(gdt + 8 * 1, desc(0, 0xFFFFF, 0x9A, 0xC))    # код, плоский 4 ГБ
        uc.mem_write(gdt + 8 * 2, desc(0, 0xFFFFF, 0x92, 0xC))    # данные, плоский 4 ГБ
        uc.mem_write(gdt + 8 * 3, desc(TEB, 0xFFF, 0x92, 0x4))    # FS -> TEB
        uc.reg_write(UC_X86_REG_GDTR, (0, gdt, 8 * 8 - 1, 0))
        uc.reg_write(UC_X86_REG_CS, 1 << 3)
        for r in (UC_X86_REG_SS, UC_X86_REG_DS, UC_X86_REG_ES, UC_X86_REG_GS):
            uc.reg_write(r, 2 << 3)
        uc.reg_write(UC_X86_REG_FS, 3 << 3)
        uc.mem_write(TEB, struct.pack('<I', 0xFFFFFFFF))
        # форма: все поля 0x300..0x400 указывают на отдельные объекты-заглушки
        self.form = OBJ
        # общая таблица виртуальных методов-пустышек: каждый слот указывает на RET
        vmt, retstub = OBJ + 0xF0000, OBJ + 0xF8000
        uc.mem_write(retstub, b'\xC3')
        uc.mem_write(vmt, struct.pack('<I', retstub) * 256)
        for k, off in enumerate(range(0x300, 0x400, 4)):
            obj = OBJ + 0x1000 * (k + 1)
            uc.mem_write(obj, struct.pack('<I', vmt))
            uc.mem_write(self.form + off, struct.pack('<I', obj))
            uc.mem_write(obj + 0x2F0, bytes([self.opts.get(off, 0)]))
            self.__dict__.setdefault('objs', {})[obj] = off
        uc.mem_write(0x51FA38, struct.pack('<I', self.newstr(APPDIR)))
        uc.mem_write(0x51F380, struct.pack('<I', self.form))   # глобальная ссылка на главную форму

    def newstr(self, s):
        b = s.encode('cp1251') if isinstance(s, str) else s
        p = self.heap + 8
        self.uc.mem_write(self.heap, struct.pack('<iI', 1, len(b)) + b + b'\0')
        self.heap = (p + len(b) + 1 + 15) & ~15
        return p if b else 0

    def rstr(self, p):
        if p == 0: return b''
        n = struct.unpack('<I', self.uc.mem_read(p - 4, 4))[0]
        return bytes(self.uc.mem_read(p, n))

    def u32(self, a): return struct.unpack('<I', self.uc.mem_read(a, 4))[0]
    def w32(self, a, v): self.uc.mem_write(a, struct.pack('<I', v & 0xFFFFFFFF))
    def reg(self, r): return self.uc.reg_read(r)

    def host(self, name):
        n = name.decode('cp1251') if isinstance(name, bytes) else name
        assert n.upper().startswith(APPDIR.upper() + '\\'), f'неожиданный путь {n!r}'
        return os.path.join(self.tmp, n[len(APPDIR) + 1:])

    # ---------- подмены RTL/VCL ----------
    def ret(self, nargs=0, eax=None):
        uc = self.uc
        esp = self.reg(UC_X86_REG_ESP)
        ra = self.u32(esp)
        uc.reg_write(UC_X86_REG_ESP, esp + 4 + 4 * nargs)
        if eax is not None: uc.reg_write(UC_X86_REG_EAX, eax & 0xFFFFFFFF)
        uc.reg_write(UC_X86_REG_EIP, ra)

    # Файлы Delphi без буфера: каждая запись сразу уходит на диск, как WriteFile в Windows
    def h_assign(self):  # AssignFile(var F; Name)
        F, n = self.reg(UC_X86_REG_EAX), self.reg(UC_X86_REG_EDX)
        old = self.files.get(F)
        if old and old.get('fh'): old['fh'].close()
        self.files[F] = {'name': self.rstr(n), 'rec': 1, 'fh': None}
        self.ret(eax=F)
    def _open(self, F, mode):
        f = self.files[F]
        if f['fh']: f['fh'].close()
        f['rec'] = self.reg(UC_X86_REG_EDX)
        f['fh'] = open(self.host(f['name']), mode)
        self.ret(eax=F)
    def h_reset(self):   self._open(self.reg(UC_X86_REG_EAX), 'r+b')
    def h_rewrite(self): self._open(self.reg(UC_X86_REG_EAX), 'w+b')
    def h_read(self):    # Read(var F; var Buf): одна запись
        F, buf = self.reg(UC_X86_REG_EAX), self.reg(UC_X86_REG_EDX); f = self.files[F]
        self.uc.mem_write(buf, f['fh'].read(f['rec']).ljust(f['rec'], b'\0'))
        self.ret(eax=F)
    def h_write(self):   # Write(var F; const Buf): одна запись
        F, buf = self.reg(UC_X86_REG_EAX), self.reg(UC_X86_REG_EDX); f = self.files[F]
        f['fh'].write(bytes(self.uc.mem_read(buf, f['rec']))); f['fh'].flush()
        self.ret(eax=F)
    def h_seek(self):
        F = self.reg(UC_X86_REG_EAX); f = self.files[F]
        f['fh'].seek(self.reg(UC_X86_REG_EDX) * f['rec']); self.ret(eax=F)
    def h_filepos(self):
        f = self.files[self.reg(UC_X86_REG_EAX)]; self.ret(eax=f['fh'].tell() // f['rec'])
    def h_filesize(self):  # FileSize(var F) в записях
        f = self.files[self.reg(UC_X86_REG_EAX)]; fh = f['fh']
        pos = fh.tell(); end = fh.seek(0, 2); fh.seek(pos)
        self.ret(eax=end // f['rec'])
    def h_close(self):
        F = self.reg(UC_X86_REG_EAX); f = self.files.get(F)
        if f and f['fh']: f['fh'].close(); f['fh'] = None
        self.ret(eax=F)
    def h_nop(self): self.ret()
    def h_lstrclr(self):
        self.w32(self.reg(UC_X86_REG_EAX), 0); self.ret()
    def h_lstrarrclr(self):
        a, n = self.reg(UC_X86_REG_EAX), self.reg(UC_X86_REG_EDX)
        for i in range(n): self.w32(a + 4 * i, 0)
        self.ret()
    def h_addref(self): self.ret(eax=self.reg(UC_X86_REG_EAX))
    def h_topchar(self):
        p = self.reg(UC_X86_REG_EAX); self.ret(eax=p if p else self.newstr(b'\0') - 0)
    def h_cat3(self):    # LStrCat3(var Dest; S1, S2)
        dst, s1, s2 = self.reg(UC_X86_REG_EAX), self.reg(UC_X86_REG_EDX), self.reg(UC_X86_REG_ECX)
        self.w32(dst, self.newstr(self.rstr(s1) + self.rstr(s2))); self.ret()
    def h_catn(self):    # LStrCatN(var Dest; N; S1..SN в стеке)
        dst, n = self.reg(UC_X86_REG_EAX), self.reg(UC_X86_REG_EDX)
        esp = self.reg(UC_X86_REG_ESP)
        parts = [self.rstr(self.u32(esp + 4 + 4 * i)) for i in range(n)][::-1]
        self.w32(dst, self.newstr(b''.join(parts))); self.ret(nargs=n)
    def h_fromarray(self):
        dst, src, mx = self.reg(UC_X86_REG_EAX), self.reg(UC_X86_REG_EDX), self.reg(UC_X86_REG_ECX)
        b = bytes(self.uc.mem_read(src, mx)).split(b'\0')[0]
        self.w32(dst, self.newstr(b)); self.ret()
    def h_fillchar(self):
        a, n, v = self.reg(UC_X86_REG_EAX), self.reg(UC_X86_REG_EDX), self.reg(UC_X86_REG_ECX) & 0xFF
        self.uc.mem_write(a, bytes([v]) * n); self.ret()
    def h_setpos(self):
        self.w32(self.reg(UC_X86_REG_EAX) + 0x2E4, self.reg(UC_X86_REG_EDX)); self.ret()
    def h_setchecked(self):
        self.uc.mem_write(self.reg(UC_X86_REG_EAX) + 0x2F0, bytes([self.reg(UC_X86_REG_EDX) & 0xFF])); self.ret()
    def h_gettext(self): # TControl.GetText(var Result)
        obj, dst = self.reg(UC_X86_REG_EAX), self.reg(UC_X86_REG_EDX)
        off = self.objs.get(obj)
        txt = {0x338: APPDIR + '\\double_result.bin'}.get(off, '')
        self.w32(dst, self.newstr(txt)); self.ret()
    def h_msg(self):     # диалог: edx = текст, 2 аргумента в стеке
        txt = self.rstr(self.reg(UC_X86_REG_EDX)).decode('cp1251', 'replace')
        res = 1
        for k, v in self.answers.items():
            if k in txt: res = v
        self.msgs.append(txt.replace('\r\n', ' '))
        self.ret(nargs=2, eax=res)
    def h_stop(self, why):
        def f():
            self.unknown = why; self.uc.emu_stop()
        return f

    HLE = {
        0x4028CC: 'h_nop', 0x402EB8: 'h_assign', 0x402F74: 'h_close', 0x403118: 'h_filepos',
        0x403168: 'h_filesize', 0x4031F0: 'h_read', 0x403344: 'h_reset', 0x403360: 'h_rewrite',
        0x40336C: 'h_seek', 0x403474: 'h_write', 0x4047E4: 'h_lstrclr', 0x404808: 'h_lstrarrclr',
        0x404A54: 'h_fromarray', 0x404AF0: 'h_cat3', 0x404B64: 'h_catn', 0x404C94: 'h_addref',
        0x404CA4: 'h_topchar', 0x4075A4: 'h_fillchar', 0x450E3C: 'h_nop', 0x4A5A24: 'h_gettext',
        0x4A5AB8: 'h_nop', 0x4C6764: 'h_setchecked', 0x4C7758: 'h_nop', 0x4C82D0: 'h_nop',
        0x4C82F0: 'h_setpos', 0x504618: 'h_msg',
    }
    SMS = {0x406A7C: 'CloseHandle', 0x406ACC: 'CreateProcessA', 0x406BFC: 'GetShortPathNameA',
           0x406D44: 'WaitForSingleObject'}

    def run(self, entry=0x510C54):
        uc = self.uc
        handlers = {a: getattr(self, n) for a, n in self.HLE.items()}
        handlers.update({a: self.h_stop(f'ветка SMS-Soft: {n}') for a, n in self.SMS.items()})
        def on_block(uc, addr, size, ud):
            if addr in handlers:
                handlers[addr]()
            elif BASE + 0x1000 <= addr < 0x510000:
                self.unknown = f'неподменённый вызов RTL/VCL @{addr:08X}'
                uc.emu_stop()
        uc.hook_add(UC_HOOK_BLOCK, on_block, begin=BASE + 0x1000, end=0x50FFFF)
        def on_chk(uc, access, addr, size, value, ud):
            if (addr - 0x2F0) in self.objs: self.checked_reads.add(self.objs[addr - 0x2F0])
        uc.hook_add(UC_HOOK_MEM_READ, on_chk, begin=OBJ, end=OBJ + 0x100000)
        sp = STACK + STACK_SZ - 0x1000
        self.w32(sp, MAGIC); uc.reg_write(UC_X86_REG_ESP, sp)
        uc.reg_write(UC_X86_REG_EAX, self.form)
        uc.reg_write(UC_X86_REG_EDX, 0 if entry == 0x510C54 else self.newstr(APPDIR + '\\prosh1.tmp'))
        err = None
        try:
            uc.emu_start(entry, MAGIC, count=50_000_000)
        except UcError as e:
            err = f'{e} @ {uc.reg_read(UC_X86_REG_EIP):08X}'
        res = os.path.join(self.tmp, 'double_result.bin')
        made = os.path.exists(res)
        if made and self.out: shutil.copy(res, self.out)
        return {'error': err, 'unknown': self.unknown, 'messages': self.msgs, 'output': made,
                'eip': uc.reg_read(UC_X86_REG_EIP), 'checkboxes_read': sorted(self.checked_reads),
                'tmp': self.tmp}

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('image'); ap.add_argument('f1'); ap.add_argument('f2'); ap.add_argument('out')
    ap.add_argument('--opt', action='append', default=[], help='поле формы (hex)=0|1, напр. 350=1')
    ap.add_argument('--patch', help='json {va_hex: "байты"} — правки в образе программы')
    ap.add_argument('--yes', action='append', default=[], help='ответить «Да» на вопрос, содержащий подстроку')
    ap.add_argument('--entry', help='вызвать отдельную функцию (hex) с edx = путь prosh1.tmp; выход = prosh1.tmp')
    a = ap.parse_args()
    opts = {int(k, 16): int(v) for k, v in (o.split('=') for o in a.opt)}
    patch = {int(k, 16): v for k, v in json.load(open(a.patch)).items()} if a.patch else None
    g = Glue(a.image, a.f1, a.f2, a.out, opts, patch, {q: 6 for q in a.yes})
    if a.entry:
        r = g.run(int(a.entry, 16))
        shutil.copy(os.path.join(g.tmp, 'prosh1.tmp'), a.out)
        r['output'] = True
    else:
        r = g.run()
    print(f"итог: {'файл создан' if r['output'] else 'файла нет'}"
          f"{'; ОСТАНОВ: ' + r['unknown'] if r['unknown'] else ''}{'; ОШИБКА: ' + r['error'] if r['error'] else ''}")
    print('прочитанные галки:', ' '.join('%X' % o for o in r['checkboxes_read']))
    for m in r['messages']: print('  сообщение:', m[:150])

if __name__ == '__main__':
    main()
