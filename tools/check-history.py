#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Verify every added commit using the checker and policy from the base tree."""

import argparse
from pathlib import Path, PurePosixPath
import re
import runpy
import subprocess
import sys

from redact import read_labels
from scan import owner_pattern

TOOLS = Path(__file__).resolve().parent
DUMP = runpy.run_path(str(TOOLS / 'adt-dump'))
SHA = re.compile(r'[a-f0-9]{40}\Z')


def git(*args):
    return subprocess.check_output(['git', *args])


def tree(revision):
    for record in git('ls-tree', '-r', '-z', revision).split(b'\0'):
        if record:
            info, path = record.split(b'\t', 1)
            mode, kind, blob = info.decode('ascii').split()
            yield path, (mode, kind, blob)


def verify(base, head, labels, owners=None):
    original = dict(tree(base))
    verified = set()
    revisions = git('rev-list', '--reverse', f'{base}..{head}').decode('ascii').splitlines()
    failures = 0
    for revision in revisions:
        current = dict(tree(revision))
        for raw_path, blob in current.items():
            if original.get(raw_path) == blob or (raw_path, blob) in verified:
                continue
            mode, kind, oid = blob
            try:
                path = PurePosixPath(raw_path.decode('ascii'))
            except UnicodeDecodeError:
                print(f'{revision}: unexpected non-ASCII path')
                failures += 1
                continue
            if (len(path.parts) != 3 or path.parts[0] not in DUMP['KINDS']
                    or not DUMP['RELEASE'].fullmatch(path.parts[1])):
                print(f'{revision}: contribution changes a path outside the ADT collection')
                failures += 1
                continue
            match = DUMP['FILE'].fullmatch(path.name)
            if not match or mode != '100644' or kind != 'blob':
                print(f'{revision}: invalid ADT file path or mode')
                failures += 1
                continue
            soc, board = match.groups()
            if DUMP['known_boards']().get(board, soc) != soc:
                print(f'{revision} {path}: invalid SoC for board')
                failures += 1
                continue
            try:
                text = git('cat-file', 'blob', oid).decode('ascii')
            except UnicodeDecodeError:
                print(f'{revision} {path}: non-ASCII ADT content')
                failures += 1
                continue
            hits = list(DUMP['document_hits'](text, labels, owners, (path.parts[1], soc, board)))
            for line, reason in hits:
                print(f'{revision} {path}:{line}: {reason}')
            if hits:
                failures += len(hits)
            else:
                verified.add((raw_path, blob))
        missing_support = any(path not in current for path in original
                              if not DUMP['RELEASE'].fullmatch(path.decode('ascii').partition('/')[0]))
        if missing_support:
            print(f'{revision}: contribution removes a path outside the ADT collection')
            failures += 1
    print(f'{len(revisions)} commits checked, {len(verified)} new ADT blobs verified, {failures} failures')
    return bool(failures)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('base')
    parser.add_argument('head')
    parser.add_argument('--owners', type=Path)
    args = parser.parse_args()
    if not SHA.fullmatch(args.base) or not SHA.fullmatch(args.head):
        parser.error('base and head must be full commit hashes')
    return verify(args.base, args.head, read_labels(TOOLS / 'labels.tsv'), owner_pattern(args.owners))


if __name__ == '__main__':
    sys.exit(main())
