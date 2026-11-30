"""Test the fixed-limb foundation at both supported Rust endpoints."""
from pathlib import Path
import subprocess
import sys


def main():
    root = Path(__file__).resolve().parents[2]
    for version in ('1.90.0', '1.100.0'):
        cargo = ['cargo', '+' + version]
        package = ['--locked', '--offline', '-p', 'brynja-math-fixed']
        subprocess.run(cargo + ['test', '--release', *package], cwd=root, check=True)
        secret = ['--features', 'secret-exponent']
        subprocess.run(cargo + ['test', '--lib', *secret, *package], cwd=root, check=True)
        subprocess.run(cargo + ['test', '--release', '--test', 'secret_power', *secret, *package], cwd=root, check=True)
        subprocess.run(cargo + ['check', '--target', 'thumbv7em-none-eabi', *secret, *package], cwd=root, check=True)
    for script in ('test-fixed-limb-package.py', 'check-fixed-limb-package.py'):
        subprocess.run([sys.executable, str(root / 'scripts/cryptography' / script)], check=True)


if __name__ == '__main__':
    main()
