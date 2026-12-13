# Copyright (c) 2026 Cristiano Maranci (IZ0IEN)
# SPDX-License-Identifier: MIT
import csv
import gzip
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from examples.synthetic import generate

ROOT = Path(__file__).resolve().parents[1]


class MatcherCLI(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.corpus = self.root / 'corpus'
        generate(self.corpus)
        self.out = self.root / 'out'

    def file(self, name, content):
        path = self.root / name
        path.write_text(content, encoding='utf-8')
        return path

    def cli(self, *args):
        return subprocess.run(
            [sys.executable, '-B', str(ROOT / 'fwmatch.py'),
             str(self.corpus / 'a.jsonl.gz'), str(self.corpus / 'b.jsonl.gz'),
             '-o', str(self.out), *map(str, args)],
            capture_output=True, text=True, check=False,
        )

    def test_exact_match_and_query(self):
        result = self.cli('--seed', self.corpus / 'training.tsv',
                          '--truth', self.corpus / 'held-out.tsv',
                          '--resolve', self.corpus / 'queries.txt')
        self.assertEqual(result.returncode, 0, result.stderr)
        summary = json.loads((self.out / 'summary.json').read_text())
        self.assertEqual(summary['by_method'], {'seed': 1, 'exact': 1})
        self.assertEqual(summary['truth'], {'ok': 1, 'wrong': 0, 'missing': 0})
        with (self.out / 'resolve.tsv').open() as stream:
            rows = list(csv.DictReader(stream, delimiter='\t'))
        self.assertEqual([row['b_addr'] for row in rows], ['0x00002020', '0x00002024', ''])

    def test_wrong_expected_match_fails(self):
        truth = self.file('wrong.tsv', '0x1020\t0x20ff\n')
        result = self.cli('--truth', truth)
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertTrue((self.out / 'truth.tsv').read_text().startswith('WRONG\t'))

    def test_missing_expected_match_fails(self):
        truth = self.file('miss.tsv', '0xffff\t0x2020\n')
        result = self.cli('--truth', truth)
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertTrue((self.out / 'truth.tsv').read_text().startswith('MISS\t'))

    def test_source_overlap_fails_before_output(self):
        truth = self.file('leak.tsv', '0x1000\t0x2020\n')
        result = self.cli('--seed', self.corpus / 'training.tsv', '--truth', truth)
        self.assertEqual(result.returncode, 2)
        self.assertIn('source endpoint overlap', result.stderr)
        self.assertFalse(self.out.exists())

    def test_destination_overlap_across_multiple_files_fails(self):
        extra_seed = self.file('more-training.tsv', '0x10ee\t0x20ee\n')
        extra_truth = self.file('more-held-out.tsv', '0x10ff\t0x20ee\n')
        result = self.cli('--seed', self.corpus / 'training.tsv', '--seed', extra_seed,
                          '--truth', self.corpus / 'held-out.tsv', '--truth', extra_truth)
        self.assertEqual(result.returncode, 2)
        self.assertIn('destination endpoint overlap', result.stderr)
        self.assertFalse(self.out.exists())

    def test_equal_values_in_different_images_are_not_overlap(self):
        seed = self.file('seed.tsv', '0x2020\t0x2000\n')
        result = self.cli('--seed', seed, '--truth', self.corpus / 'held-out.tsv')
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_empty_truth_fails(self):
        truth = self.file('empty.tsv', '# no pairs\n')
        result = self.cli('--truth', truth)
        self.assertEqual(result.returncode, 2)
        self.assertIn('no pairs', result.stderr)

    def test_unsupported_format_fails(self):
        with gzip.open(self.corpus / 'b.jsonl.gz', 'wt', encoding='utf-8') as stream:
            stream.write('{"format": 99}\n')
        result = self.cli()
        self.assertEqual(result.returncode, 1)
        self.assertIn('99', result.stderr)


class HistoricalClassifier(unittest.TestCase):
    def test_tables_with_synthetic_reference(self):
        with tempfile.TemporaryDirectory() as temporary:
            work = Path(temporary)
            (work / 'ext_by_root.tsv').write_text(
                'target\tkind\troots\n0x1010\tCALL\tsvc.print\n', encoding='utf-8',
            )
            resolve = work / 'resolve.tsv'
            resolve.write_text(
                'a_addr\tb_addr\tmethod\tconfidence\n0x1010\t0x2010\tfunc/exact\t1.0\n',
                encoding='utf-8',
            )
            result = subprocess.run(
                [sys.executable, '-B', str(ROOT / 'examples/classify_refs.py'),
                 str(work), str(resolve), str(work / 'out')],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            with (work / 'out' / 'matrix.tsv').open() as stream:
                row, = csv.DictReader(stream, delimiter='\t')
            self.assertEqual((row['category'], row['status']), ('ICAP_CORE', 'AUTO_MATCHED'))
