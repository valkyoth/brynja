"""Test the fixed-limb foundation at both supported Rust endpoints."""
from pathlib import Path
import subprocess


def main():
    root = Path(__file__).resolve().parents[2]
    for version in ('1.90.0', '1.100.0'):
        cargo = ['cargo', '+' + version]
        package = ['--locked', '--offline', '-p', 'brynja-math-fixed']
        subprocess.run(cargo + ['test', '--release', *package], cwd=root, check=True)
        subprocess.run(cargo + ['check', '--target', 'thumbv7em-none-eabi', *package], cwd=root, check=True)


if __name__ == '__main__':
    main()
