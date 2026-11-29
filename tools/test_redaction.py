# SPDX-License-Identifier: GPL-2.0-or-later
import base64
from pathlib import Path
import re
import runpy
import subprocess
import sys
import tempfile
import unittest

from adt import ADTNodeStruct
from redact import export, read_labels
from scan import value_hits

TOOLS = Path(__file__).resolve().parent
DUMP = runpy.run_path(str(TOOLS / 'adt-dump'))
OWNER = re.compile(r'\bexampleperson\b', re.I)


def property_bytes(name, value, template=False):
    return {'name': name, 'size': len(value) | (0x80000000 if template else 0), 'value': value}


def node(name, props=(), children=()):
    props = [property_bytes('name', name.encode('ascii') + b'\0'), *props]
    return {'property_count': len(props), 'child_count': len(children),
            'properties': props, 'children': list(children)}


def fixture(sensitive=()):
    chosen = node('chosen', [property_bytes('system-firmware-version', b'mBoot-20457.41.3\0'),
                             property_bytes('chip-id', (0x6050).to_bytes(4, 'little'))])
    root = node('device-tree', [property_bytes('target-type', b'K114s\0'), *sensitive], [chosen])
    return ADTNodeStruct.build(root)


class RedactionTests(unittest.TestCase):
    def setUp(self):
        self.labels = read_labels(TOOLS / 'labels.tsv')

    def test_binary_values_are_zeroed_without_removing_properties(self):
        name = 'exampleperson'
        values = [b'ABC123DE45\0', bytes.fromhex('021234567890'), name.encode(),
                  name.encode('utf-16le'), name.encode('utf-16be'), name.encode('utf-32le'),
                  name.encode().hex().encode(), base64.b64encode(name.encode())]
        props = [property_bytes('serial-number', values[0]),
                 property_bytes('local-mac-address', values[1])]
        props.extend(property_bytes(f'UnusedStringProperty{i}', value)
                     for i, value in enumerate(values[2:]))
        props.append(property_bytes('config-number', b'syscfg/CFG#/0x40,private\0', True))
        rendered = export(fixture(props), self.labels, OWNER)
        for prop, value in zip(props, values, strict=False):
            self.assertIn(f"{prop['name']} = zeroes({len(value):#x})", rendered)
        self.assertIn('config-number = << syscfg/CFG#/0x40,zeroes/0x40 >>', rendered)
        self.assertIn('target-type = K114s', rendered)
        self.assertFalse(list(DUMP['document_hits'](rendered, self.labels, OWNER)))

    def test_scanner_finds_plain_and_encoded_identifiers(self):
        for token in ('ABC123DE45', '021234567890', 'abcdefabcdefabcd',
                      '11111111-2222-4333-8444-555555555555', 'hello@example.test',
                      'mbp', 'k114s', 'j616s', 'exampleperson'):
            for encoded in (token, token.encode().hex(), token.encode('utf-16be').hex(),
                            base64.b64encode(token.encode('utf-16le')).decode()):
                with self.subTest(token=token, encoded=encoded):
                    self.assertTrue(value_hits('unknown', encoded, OWNER))

    def test_history_gate_rejects_a_leak_removed_at_the_head(self):
        with tempfile.TemporaryDirectory() as temp:
            repo = Path(temp)

            def git(*args):
                return subprocess.check_output(
                    ['git', '-c', 'user.name=Test', '-c', 'user.email=test@example.test', *args],
                    cwd=repo, stderr=subprocess.STDOUT, text=True).strip()

            git('init', '-b', 'main')
            git('commit', '--allow-empty', '-m', 'base')
            base = git('rev-parse', 'HEAD')
            relative = DUMP['write_dump'](fixture(), repo, None, self.labels, OWNER)
            artifact = repo / relative
            clean = artifact.read_text()
            artifact.write_text(clean.replace('target-type = K114s',
                                              'target-type = K114s\n    serial-number = ABC123DE45'))
            git('add', '--', str(relative))
            git('commit', '-m', 'unclean')
            artifact.write_text(clean)
            git('add', '--', str(relative))
            git('commit', '-m', 'clean')
            bad = subprocess.run([sys.executable, str(TOOLS / 'check-history.py'),
                                  base, git('rev-parse', 'HEAD')],
                                 cwd=repo, capture_output=True, text=True)
            self.assertEqual(bad.returncode, 1, bad.stderr)
            self.assertIn('private property has a value', bad.stdout)
            git('switch', '--detach', base)
            DUMP['write_dump'](fixture(), repo, None, self.labels, OWNER)
            git('add', '--', str(relative))
            git('commit', '-m', 'verified')
            good = subprocess.run([sys.executable, str(TOOLS / 'check-history.py'),
                                   base, git('rev-parse', 'HEAD')],
                                  cwd=repo, capture_output=True, text=True)
            self.assertEqual(good.returncode, 0, good.stdout + good.stderr)

    def test_exact_output_path_and_policy_check(self):
        with tempfile.TemporaryDirectory() as temp:
            parent = Path(temp)
            relative = DUMP['write_dump'](fixture(), parent, None, self.labels, OWNER)
            self.assertEqual(relative, Path('live/27.2/t6050-k114s.txt'))
            self.assertTrue(DUMP['verify_path'](parent / relative, self.labels, OWNER))
            text = (parent / relative).read_text()
            self.assertIn('system-firmware-version = ', text)
            self.assertNotIn('system-firmware-version = zeroes', text)
            wrong_version = ('27.0', 't6050', 'k114s')
            self.assertTrue(any(reason == 'loader firmware disagrees with the version directory'
                                for _, reason in DUMP['document_hits'](text, self.labels, OWNER,
                                                                       wrong_version)))
            altered = text.replace('target-type = K114s', 'target-type = K114s\n    config-number = 12345')
            self.assertTrue(list(DUMP['document_hits'](altered, self.labels, OWNER)))
            with self.assertRaises(FileExistsError):
                DUMP['write_dump'](fixture(), parent, None, self.labels, OWNER)


if __name__ == '__main__':
    unittest.main()
