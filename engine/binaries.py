from pathlib import Path, PureWindowsPath
import json
import struct
import pefile
from common import digest, powershell, read, report, row


def decode(s):
    return s.decode('utf-8', 'replace') if s else ''


def imports(pe):
    return sorted({decode(d.dll).lower() for field in ('DIRECTORY_ENTRY_IMPORT', 'DIRECTORY_ENTRY_DELAY_IMPORT')
                   for d in getattr(pe, field, [])})


def inspect(path):
    path = Path(path)
    data = read(path)
    with pefile.PE(data=data, fast_load=True) as pe:
        if pe.FILE_HEADER.Machine != 0x8664 or pe.PE_TYPE != 0x20b or not 1 <= len(pe.sections) <= 96:
            raise ValueError('Expected AMD64 PE32+')
        if len(pe.sections) != pe.FILE_HEADER.NumberOfSections:
            raise ValueError('Invalid section table')
        sections = []
        for s in pe.sections:
            start, size = s.PointerToRawData, s.SizeOfRawData
            if start + size > len(data) or s.VirtualAddress + s.Misc_VirtualSize > pe.OPTIONAL_HEADER.SizeOfImage:
                raise ValueError('Section outside file or image')
            sections.append(dict(name=decode(s.Name.rstrip(b'\0')), rva=hex(s.VirtualAddress),
                                 file_offset=hex(start), size=size, sha256=digest(data[start:start+size])))
        pe.parse_data_directories(directories=[0, 1, 13])
        exports = [dict(name=decode(x.name) or f'ordinal #{x.ordinal}', rva=hex(x.address),
                        forwarder=decode(x.forwarder)) for x in getattr(getattr(pe, 'DIRECTORY_ENTRY_EXPORT', None), 'symbols', [])]
        metadata = dict(name=path.name, sha256=digest(data), size=len(data), machine='AMD64',
                        sections=sections, imports=imports(pe), exports=exports, warnings=pe.get_warnings())
    auth = powershell("""$s=Get-AuthenticodeSignature -LiteralPath $env:TG_INPUT
[pscustomobject]@{status=$s.Status.ToString(); signer=$s.SignerCertificate.Subject} | ConvertTo-Json -Compress""", path)
    metadata['authenticode'] = json.loads(auth)
    if digest(read(path)) != metadata['sha256']:
        raise ValueError('File changed during inspection')
    return metadata


def binary(path, other=None):
    a = inspect(path)
    if other:
        b = inspect(other)
        rows = []
        for key in ('imports','exports','sections'):
            def index(doc):
                return {str(i if isinstance(i, str) else i['name']): i for i in doc[key]}
            left, right = index(a), index(b)
            if len(left) != len(a[key]) or len(right) != len(b[key]):
                raise ValueError(f'Ambiguous {key} names. Inspect the files separately.')
            for name in sorted(left.keys() | right.keys()):
                if left.get(name) == right.get(name):
                    continue
                state = 'Added' if name not in left else 'Removed' if name not in right else 'Changed'
                rows.append(row(state, name, key, dict(before=left.get(name), after=right.get(name))))
        rows.append(row('Info', 'Build identity', 'SHA-256 · Authenticode', dict(before=a,after=b)))
        return report('PE diff', a['name']+' → '+b['name'], f'{len(rows)-1} metadata changes · no semantic inference', rows,
                      before=a['sha256'], after=b['sha256'])
    rows = [row('Info',a['name'],a['authenticode']['status'],a)]
    rows += [row('Section',s['name'],str(s['size'])+' bytes',s) for s in a['sections']]
    rows += [row('Import',name,'DLL',dict(module=name)) for name in a['imports']]
    rows += [row('Export',e['name'],e['rva'],e) for e in a['exports']]
    return report('PE',a['name'],f"{len(a['sections'])} sections · {len(a['imports'])} imports · {len(a['exports'])} exports",rows,sha256=a['sha256'])


def crash(path):
    data = read(path, 256*1024**2)
    if Path(path).suffix.lower() == '.json':
        doc = json.loads(data)
        r = doc.get('document',doc).get('report',doc)
        frames = (r.get('crash') or {}).get('frames',[])
        if not isinstance(frames,list) or not 1 <= len(frames) <= 256:
            raise ValueError('Expected a ReverseLab crash report with 1–256 frames')
        rows = [row('Frame',str(f.get('symbol') or 'Unknown'), str(f.get('module'))+' · '+str(f.get('rva')),f) for f in frames]
        return report('Crash',Path(path).name,'Imported stack · symbol attribution belongs to source report',rows,
                      sha256=digest(data),exception=r['crash'].get('code'),events=r.get('events',[])[:128])

    def span(p,n):
        if p < 0 or p+n > len(data):
            raise ValueError('Truncated minidump')
        return memoryview(data)[p:p+n]

    def fields(fmt,pos):
        return struct.unpack(fmt,span(pos,struct.calcsize(fmt)))

    sig, version, count, directory = fields('<4sIII',0)
    if sig != b'MDMP' or version & 0xffff != 0xA793 or not 1 <= count <= 4096:
        raise ValueError('Invalid minidump header')
    streams = {}
    for i in range(count):
        kind,n,p = fields('<III',directory+12*i)
        span(p,n)
        if kind in (4,6) and kind in streams:
            raise ValueError('Ambiguous dump streams')
        streams[kind] = p,n
    if 6 not in streams or streams[6][1] < 168:
        raise ValueError('No complete exception stream')
    p = streams[6][0]
    thread, code, va = fields('<I4xI12xQ',p)
    rows, matches = [], []
    if 4 in streams:
        p,size = streams[4]
        total, = fields('<I',p)
        if total > 8192 or 4+108*total > size:
            raise ValueError('Invalid module list')
        for i in range(total):
            base,length,_,stamp,word = fields('<QIIII',p+4+108*i)
            n, = fields('<I',word)
            if n > 65536 or n%2 or base+length > 2**64:
                raise ValueError('Invalid module record')
            name = PureWindowsPath(bytes(span(word+4,n)).decode('utf-16-le')).name
            detail = dict(base_va=hex(base), image_size=length, pe_timestamp=stamp)
            if base <= va < base+length:
                matches.append(dict(module=name,rva=hex(va-base)))
            rows.append(row('Module',name,hex(base),detail))
    info = dict(thread=thread, exception=hex(code), exception_va=hex(va), location=matches[0] if len(matches)==1 else None)
    rows.insert(0,row('Exception',hex(code),str((info['location'] or {}).get('module','Unknown')),info))
    return report('Crash',Path(path).name,'Minidump exception and modules · for frames import a symbolized JSON report',rows,sha256=digest(data),**info)
