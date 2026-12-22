"""Read classic DEF group tables, without decoding pixels."""
import struct

def groups(data):
    if len(data)<784: raise ValueError('Truncated DEF header')
    count=struct.unpack_from('<I',data,12)[0]; pos=784; result={}
    if count>4096: raise ValueError('Invalid group count')
    for _ in range(count):
        if pos+16>len(data): raise ValueError('Truncated group header')
        group,n=struct.unpack_from('<II',data,pos); pos+=16
        if group in result or pos+17*n>len(data): raise ValueError('Invalid group table')
        pos+=13*n
        for i in range(n):
            offset=struct.unpack_from('<I',data,pos+4*i)[0]
            if offset+32>len(data): raise ValueError('Invalid frame offset')
        pos+=4*n; result[group]=n
    return result
