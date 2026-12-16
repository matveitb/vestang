#!/usr/bin/env python3
"""Разбор ресурса окна Delphi/C++Builder (TPF0): компоненты, подписи, состояние галок.

    dfm.py <образ> <смещение TPF0 hex>
"""
import sys,struct,re
img=open(sys.argv[1],'rb').read(); start=int(sys.argv[2],16)
d=img[start:start+0x20000]; pos=4
def ss():
    global pos
    n=d[pos]; s=d[pos+1:pos+1+n]; pos+=1+n; return s.decode('cp1251','replace')
def value():
    global pos
    t=d[pos]; pos+=1
    if t in (0,8,9,13): return {8:False,9:True}.get(t)
    if t==1:
        while d[pos]!=0: value()
        pos+=1; return None
    if t==2: v=struct.unpack_from('<b',d,pos)[0]; pos+=1; return v
    if t==3: v=struct.unpack_from('<h',d,pos)[0]; pos+=2; return v
    if t==4: v=struct.unpack_from('<i',d,pos)[0]; pos+=4; return v
    if t==5: pos+=10; return None
    if t in (6,7): return ss()
    if t==10: n=struct.unpack_from('<I',d,pos)[0]; pos+=4+n; return None
    if t==11:
        while d[pos]!=0: ss()
        pos+=1; return None
    if t==12: n=struct.unpack_from('<I',d,pos)[0]; s=d[pos+4:pos+4+n]; pos+=4+n; return s.decode('cp1251','replace')
    if t==14:
        while d[pos]!=0:
            if d[pos] in (2,3,4): value()
            assert d[pos]==1; pos+=1
            while d[pos]!=0: ss(); value()
            pos+=1
        pos+=1; return None
    if t==15: pos+=4; return None
    if t in (16,17,19): pos+=8; return None
    if t==18: n=struct.unpack_from('<I',d,pos)[0]; s=d[pos+4:pos+4+2*n]; pos+=4+2*n; return s.decode('utf-16le','replace')
    if t==20: n=struct.unpack_from('<I',d,pos)[0]; s=d[pos+4:pos+4+n]; pos+=4+n; return s.decode('utf-8','replace')
    raise ValueError(f'тип {t} @{pos-1:X}')
out=[]
def obj(depth):
    global pos
    if d[pos] & 0xF0 == 0xF0:
        fl=d[pos]; pos+=1
        if fl & 2: value()
    cls=ss(); name=ss(); props={}
    while d[pos]!=0:
        p=ss(); props[p]=value()
    pos+=1
    out.append((depth,cls,name,props))
    while d[pos]!=0: obj(depth+1)
    pos+=1
obj(0)
def field_off(name):
    b=name.encode()
    for m in re.finditer(re.escape(bytes([len(b)])+b),img):
        p=m.start()
        if p>=6:
            off=struct.unpack_from('<I',img,p-6)[0]
            if 0x2F0<=off<0x500: return off
    return None
for depth,cls,name,props in out:
    cap=props.get('Caption')
    if cap is None or 'Label' in cls or depth==0: continue
    fo=field_off(name)
    print(f'  {("+%03X"%fo) if fo else "    "}  {cls:18} {name:22} «{cap}»' + ('  [ВКЛ по умолчанию]' if props.get('Checked') is True else ''))
