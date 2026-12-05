"""Read existing CI ZIP metadata or selected members as data only."""
import hashlib
import io
import json
from pathlib import Path, PurePosixPath
import sys
import urllib.request
import zipfile


class RangeFile(io.RawIOBase):
    def __init__(self, url, size):
        self.url, self.size, self.position = url, size, 0
        self.read_ranges = []

    def seekable(self):
        return True

    def readable(self):
        return True

    def tell(self):
        return self.position

    def seek(self, offset, whence=0):
        self.position = offset if whence == 0 else (self.position if whence == 1 else self.size) + offset
        if not 0 <= self.position <= self.size:
            raise ValueError('ZIP seek outside original archive')
        return self.position

    def read(self, count=-1):
        if count < 0:
            count = self.size - self.position
        count = min(count, self.size - self.position)
        if count == 0:
            return b''
        start, end = self.position, self.position + count - 1
        request = urllib.request.Request(self.url, headers={'Range':f'bytes={start}-{end}'})
        with urllib.request.urlopen(request, timeout=45) as response:
            if response.status != 206 or response.headers.get('Content-Range') != f'bytes {start}-{end}/{self.size}':
                raise ValueError('server did not honor exact original ZIP range')
            raw = response.read(count + 1)
        if len(raw) != count:
            raise ValueError('incomplete original ZIP range')
        self.read_ranges.append({'start':start,'bytes':count,'sha256':hashlib.sha256(raw).hexdigest()})
        self.position += count
        return raw


def main():
    url, size, directory, operation = sys.argv[1:5]
    root=Path(directory)
    root.mkdir(parents=True,exist_ok=True)
    stream=RangeFile(url,int(size))
    with zipfile.ZipFile(stream) as source:
        items=source.infolist()
        if len(items) != len({item.filename for item in items}):
            raise ValueError('duplicate original ZIP member')
        inventory=[{'path':item.filename,'bytes':item.file_size,'compressed_bytes':item.compress_size,'crc32':f'{item.CRC:08x}','header_offset':item.header_offset,'compression':item.compress_type} for item in items]
        (root/'central-inventory.json').write_text(json.dumps(inventory,sort_keys=True,indent=2)+'\n')
        selected=[]
        if operation == 'read-selected':
            names=json.loads((root/'selection.json').read_text())
            for name in names:
                item=source.getinfo(name)
                path=PurePosixPath(name)
                if path.is_absolute() or '..' in path.parts or item.file_size > 8*1024*1024:
                    raise ValueError('unreviewed archive path or size')
                raw=source.read(item)
                target=root/'selected'/name
                target.parent.mkdir(parents=True,exist_ok=True)
                target.write_bytes(raw)
                selected.append({'path':name,'bytes':len(raw),'sha256':hashlib.sha256(raw).hexdigest(),'git_blob':hashlib.sha1(f'blob {len(raw)}\0'.encode()+raw).hexdigest(),'crc32':f'{item.CRC:08x}','full_crc_verified':True})
            (root/'selected-read.json').write_text(json.dumps({'archive_size':int(size),'selected':selected,'ranges':stream.read_ranges,'artifact_executed':False},sort_keys=True,indent=2)+'\n')
        elif operation != 'inventory':
            raise ValueError('unknown data operation')
        (root/f'{operation}-ranges.json').write_text(json.dumps(stream.read_ranges,sort_keys=True,indent=2)+'\n')
        print(json.dumps({'members':len(items),'decoded_bytes':sum(x.file_size for x in items),'range_bytes_read':sum(x['bytes'] for x in stream.read_ranges),'selected_count':len(selected),'artifact_executed':False}))


if __name__ == '__main__':
    main()
