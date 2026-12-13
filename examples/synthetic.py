# Copyright (c) 2026 Cristiano Maranci (IZ0IEN)
# SPDX-License-Identifier: MIT
"""Generate a small, invented signature corpus and training/held-out tables."""

import argparse
import gzip
import json
from pathlib import Path


def generate(directory):
    directory.mkdir()
    for name, base in (('a', 0x1000), ('b', 0x2000)):
        rows = [
            {'format': 1, 'program': f'synthetic-{name}', 'sha256': None,
             'language': 'synthetic', 'image_base': base, 'min': base, 'max': base + 0xff},
            {'e': base, 'n': 'anchor', 't': 0, 'o': [0, 4, 8, 12],
             'h': [11, 12, 13, 14], 'm': [1, 2, 3, 4], 'r': [], 's': []},
            {'e': base + 0x20, 'n': 'example', 't': 0, 'o': [0, 4, 8, 12],
             'h': [21, 22, 23, 24], 'm': [1, 5, 6, 4], 'r': [], 's': []},
        ]
        with gzip.open(directory / f'{name}.jsonl.gz', 'wt', encoding='utf-8') as stream:
            for row in rows:
                stream.write(json.dumps(row) + '\n')
    (directory / 'training.tsv').write_text('0x1000\t0x2000\tanchor\n', encoding='utf-8')
    (directory / 'held-out.tsv').write_text('0x1020\t0x2020\texact match\n', encoding='utf-8')
    (directory / 'queries.txt').write_text('0x1020\n0x1024\n0xFFFF\n', encoding='utf-8')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('directory', type=Path)
    generate(parser.parse_args().directory)
