"""Run the four public Windows throughput fixtures once, recording every paired sample."""
import csv
import ctypes
import hashlib
import io
from pathlib import Path
import platform
import subprocess
import sys


def main(directory):
    if (platform.system(), platform.machine()) != ('Windows', 'AMD64'):
        raise ValueError('run inside the Windows x64 guest')
    # Set affinity only for this throwaway measurement process and its children.
    kernel = ctypes.WinDLL('kernel32', use_last_error=True)
    kernel.GetCurrentProcess.restype = ctypes.c_void_p
    kernel.SetProcessAffinityMask.argtypes = (ctypes.c_void_p, ctypes.c_size_t)
    if not kernel.SetProcessAffinityMask(kernel.GetCurrentProcess(), 1):
        raise ctypes.WinError(ctypes.get_last_error())
    with (directory / 'windows-throughput.csv').open('x', newline='') as out:
        writer = csv.writer(out, lineterminator='\n')
        writer.writerow('rust,executable_sha256,operation,bytes,chunk,pair,records,portable_ns,native_ns'.split(','))
        for version in ('1.90.0', '1.100.0'):
            for name in ('mac', 'aead'):
                exe = directory / f'bench-{name}-{version}.exe'
                digest = hashlib.sha256(exe.read_bytes()).hexdigest()
                data = subprocess.check_output([exe, '--bench'], text=True, timeout=300)
                if hashlib.sha256(exe.read_bytes()).hexdigest() != digest:
                    raise ValueError('measured executable changed')
                rows = csv.DictReader(io.StringIO(data))
                p = range(12)
                if name == 'mac':
                    expected = {('mac', n, c, i) for n, c in [
                        *((n, n) for n in (16,63,64,65,256,1023,1024,1025,1500,4096,16384)),
                        (16384,17), (16384,1500)] for i in p}
                else:
                    expected = {(op, n, n, i) for op in ('seal', 'open') for n in (64,256,1024,1500,4096,16384) for i in p}
                for row in rows:
                    n = int(row['bytes'])
                    key = row.get('operation', 'mac'), n, int(row.get('chunk', n)), int(row['pair'])
                    expected.remove(key)
                    reps = int(row['records'])
                    timings = int(row['portable_ns']), int(row['owner_ns' if name == 'mac' else 'paired_ns'])
                    if reps != 524288 // n or min(timings) <= 0:
                        raise ValueError('invalid paired sample')
                    writer.writerow((version, digest, *key, reps, *timings))
                out.flush()
                if expected:
                    raise ValueError('missing throughput samples')


if __name__ == '__main__':
    main(Path(sys.argv[1]).resolve(strict=True))
