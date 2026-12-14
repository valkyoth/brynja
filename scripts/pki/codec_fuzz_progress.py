"""Require source-bound one-hour BER or CER campaign evidence."""

import argparse
from pathlib import Path
import runpy


ROOT = Path(__file__).resolve().parents[2]


def require(kind, root=ROOT):
    runner = runpy.run_path(str(root / 'scripts/assurance/codec_fuzz.py'))
    codec = 'ber' if kind == 'ber-bounded' else kind
    targets = runner['selected'](codec)
    expected = tuple(f'{codec}_{area}' for area in ('frames', 'values', 'schema'))
    if targets != expected:
        raise ValueError(f'{codec.upper()} campaign inventory changed')
    digest = runner['source']()
    for target in targets:
        try:
            runner['verify'](target, digest)
        except (OSError, KeyError, ValueError) as error:
            raise ValueError(f'missing or stale one-hour {codec.upper()} campaign: {target}') from error
    label = 'bounded BER parser/writer' if kind == 'ber-bounded' else codec.upper()
    print(f'{label} campaigns PASS for source SHA-256 {digest}')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--require', choices=('ber', 'cer', 'ber-bounded'), required=True)
    args = parser.parse_args()
    try:
        require(args.require)
    except ValueError as error:
        parser.error(str(error))
