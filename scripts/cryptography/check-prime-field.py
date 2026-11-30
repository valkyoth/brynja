"""Run the public-input field fixture at both supported Rust endpoints."""
from pathlib import Path
import subprocess
import sys


if __name__ == '__main__':
    root = Path(__file__).resolve().parents[2]
    scripts = root / 'scripts/cryptography'
    for check in ('test-prime-field-proofs.py', 'prime_field_proofs.py'):
        subprocess.run([sys.executable, str(scripts / check)], cwd=root, check=True)
    subprocess.run([sys.executable, str(root / 'scripts/cryptography/prime_field_vectors.py'),
                    '--check'], cwd=root, check=True)
    for version in ('1.90.0', '1.100.0'):
        run = ['cargo', '+' + version]
        leaf = ['--offline', '--locked', '-p', 'brynja-math-prime-field']
        for cmd in (['test'], ['test', '--release'], ['check', '--target', 'thumbv7em-none-eabi']):
            subprocess.run(run + cmd + leaf, cwd=root, check=True)
    subprocess.run([sys.executable, str(root / 'scripts/cryptography/check-prime-field-package.py')],
                   cwd=root, check=True)
