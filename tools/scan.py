#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Check ADT text for identifying values. Diagnostics never print matched data."""

import argparse
import base64
import binascii
from pathlib import Path
import re

ZERO = re.compile(r'zeroes\(0x[0-9a-f]+\)')
SYSCFG = re.compile(r'<< syscfg/([A-Za-z0-9#_-]{4})(?:/(0x[0-9a-f]+|[0-9]+),zeroes/\2)? >>')
PROPERTY = re.compile(r'^ +([A-Za-z0-9#_.,+@-]+) = (.*)$', re.S)
NODE = re.compile(r'^ *(?:[A-Za-z0-9#_.,+@-]+) \{$')
BOARD = re.compile(r'[jk]\d{2,4}[a-z]{0,3}(?:ap)?\Z', re.I)
SOC = re.compile(r't\d{4}\Z')
LABEL = re.compile(r'[A-Za-z0-9#_.,+@-]{1,64}\Z')

# Match private fields even when their contents do not look like an identifier.
SENSITIVE = re.compile(
    r'^(?:unusedstringproperty|osenvironment$|rpnh$|vuid$)|'
    r'(?:serial(?:-number|-no|number|no)?$)|'
    r'nvram|(?:^|[-_,])(?:mac[-_]?address|ecid|nonce|seed|uuid|udid|guid|imei|meid|'
    r'key|keybag|hash|cert|entropy|snapshot|syscfg|boot[-_]?args?|bootp|measurement|'
    r'ticket|account|password|credential|secret|token|edid|eeprom|ssid|hostname|'
    r'username|calibration|locale)(?:$|[-_,])|'
    r'unique[-_]|unit[-_]id|(?:chip|device|board)[-_]uid|die[-_]id|auth[-_]blob|'
    r'host[-_]os|config-number|model-config|region|country-of-origin|manifest|'
    r'(?:wifi|wlan|bluetooth|bt|ethernet)[-_,].*(?:addr|mac)|'
    r'(?:volume|computer|owner|host|user)[-_]name', re.I)
PATTERNS = {
    'email': re.compile(r'[\w.%+-]+@[\w.-]+\.[a-z]{2,}', re.I),
    'UUID': re.compile(r'(?<![\da-f])[\da-f]{8}(?:-[\da-f]{4}){3}-[\da-f]{12}(?![\da-f])', re.I),
    'compact UUID': re.compile(r'(?<![\da-f])(?!0{32}(?![\da-f]))[\da-f]{32}(?![\da-f])', re.I),
    'MAC': re.compile(r'(?<![\da-f])(?!(?:00[:-]){5}00)(?:[\da-f]{2}[:-]){5}[\da-f]{2}(?![\da-f])|'
                      r'(?<![\da-f])(?!0{12}(?![\da-f]))[\da-f]{12}(?![\da-f])', re.I),
    'ECID': re.compile(r'(?<![\da-f])(?:0x)?(?!0{16}(?![\da-f]))[\da-f]{16}(?![\da-f])', re.I),
    'serial': re.compile(r'(?<![a-zA-Z0-9])(?=[A-Z0-9]{10,12}(?![a-zA-Z0-9]))'
                         r'(?=[A-Z0-9]*[A-Z])(?=[A-Z0-9]*\d)[A-Z0-9]{10,12}(?![a-zA-Z0-9])'),
    'hostname': re.compile(r'\b(?:[\w-]+\.(?:local|lan|internal|home\.arpa)|'
                           r'(?:mbp|macbook|imac|macmini|[jk]\d{3}[a-z]?)'
                           r'(?:[-_][\w-]+)?)(?![\w-])', re.I),
    'home path': re.compile(r'/(?:Users|home|Volumes)/[^/\s]+', re.I),
    'IPv4': re.compile(r'(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])'),
}
NUMBER = r'(?:0x[0-9a-fA-F]{1,16}|[0-9]{1,20})'
SCALAR = re.compile(NUMBER)
NUMBER_LIST = re.compile(r'\[(?:' + NUMBER + r'(?:, ' + NUMBER + r')*)?\]')
CELL_VALUE = re.compile(r'(?:' + NUMBER + r'|ListContainer: \n        ' + NUMBER +
                        r'(?:\n        ' + NUMBER + r')*)')
CONTAINER_FIELD = re.compile(r'\n    (?:addr|bus_addr|parent_addr|size) = ')
HEX = re.compile(r'(?<![\w])(?:[0-9a-fA-F]{2}){3,}(?![\w])')
BASE64 = re.compile(r'(?<![\w+/])[A-Za-z0-9+/]{4,}={0,2}(?![\w+/=])')

IDENTITY_FIELDS = {'target-type', 'target-sub-type', 'compatible', 'model', 'platform-name'}
VERSION_FIELDS = {'firmware-version', 'system-firmware-version', 'device-tree-tag'}
VERSION = re.compile(r'(?:[im]Boot|EmbeddedDeviceTrees)-[0-9]+(?:\.[0-9]+){1,4}\Z')
HARDWARE_WORD_FIELDS = {'reg', 'ranges', 'cpu-impl-reg', 'assigned-addresses', 'dma-ranges'}


def decoded_text(value):
    """Inspect contiguous encodings and both byte orders of wide strings."""
    hex_runs = HEX.finditer(value)
    base64_runs = BASE64.finditer(value)
    for runs, decoder in ((hex_runs, bytes.fromhex), (base64_runs, base64.b64decode)):
        for m in runs:
            token = m[0]
            if len(token) > 65536:
                continue
            try:
                data = decoder(token)
            except (ValueError, binascii.Error):
                continue
            yield from byte_text(data)


def byte_text(data):
    yield data.decode('utf-8', errors='replace')
    for width in (2, 4):
        for offset in range(width):
            for byteorder in ('le', 'be'):
                text = data[offset:].decode(f'utf-{8 * width}-{byteorder}', errors='replace')
                if any(c.isascii() and c.isalnum() for c in text):
                    yield text


def indicators(value, owners=None, *, hardware=False):
    if hardware:
        # Zero-extended addresses and sizes in typed hardware tables.
        value = re.sub(r'\b0x0{6,}[a-fA-F\d]{1,10}\b', '', value)
    for label, pattern in PATTERNS.items():
        if pattern.search(value):
            yield label
    if owners and owners.search(value):
        yield 'owner name'


def value_hits(key, value, owners=None):
    if ZERO.fullmatch(value) or SYSCFG.fullmatch(value):
        return set()
    if SENSITIVE.search(key):
        return {'private property has a value'}
    if key in VERSION_FIELDS and VERSION.fullmatch(value):
        return set()
    if key in IDENTITY_FIELDS:
        # Board and SoC model identifiers are public in these fields only.
        value = re.sub(r'\b[JK]\d{2,4}[A-Z]{0,3}(?:AP)?\b', '', value, flags=re.I)
    hits = set(indicators(value, owners, hardware=key in HARDWARE_WORD_FIELDS))
    for decoded in decoded_text(value):
        hits.update(indicators(decoded, owners))
    return hits


def numeric_value(key, value):
    if SCALAR.fullmatch(value) or NUMBER_LIST.fullmatch(value) or value == 'None':
        return True
    if key not in HARDWARE_WORD_FIELDS or not value.startswith('[Container: ') or not value.endswith(']'):
        return False
    for row in value[len('[Container: '):-1].split(', Container: '):
        fields = CONTAINER_FIELD.split(row)
        if fields[0] or len(fields) not in (3, 4) or not all(CELL_VALUE.fullmatch(f) for f in fields[1:]):
            return False
    return True


def entries(text):
    lines = iter(enumerate(text.splitlines(), 1))
    for number, line in lines:
        prop = PROPERTY.fullmatch(line)
        if prop and prop[1] in HARDWARE_WORD_FIELDS and prop[2] == '[Container: ':
            while not line.endswith(']'):
                following = next(lines, None)
                if following is None:
                    break
                line += '\n' + following[1]
        yield number, line


def scan_file(path, owners):
    for number, line in entries(path.read_text(encoding='ascii')):
        if not line or line.strip() == '}':
            continue
        prop = PROPERTY.fullmatch(line)
        if prop:
            key, value = prop.groups()
            hits = set(indicators(key, owners)) | value_hits(key, value, owners)
        elif NODE.fullmatch(line):
            hits = set(indicators(line.strip()[:-2], owners))
        else:
            hits = {'unrecognized dump line'}
        for hit in sorted(hits):
            yield number, hit


def owner_pattern(path):
    if path is None:
        return None
    names = [line.strip() for line in path.read_text().splitlines() if line.strip()]
    if names:
        return re.compile(r'(?<![A-Za-z0-9])(?:' + '|'.join(map(re.escape, names)) +
                          r')(?![A-Za-z0-9])', re.I)
    return None


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('paths', type=Path, nargs='+', help='ADT text files or collection directories')
    parser.add_argument('--owners', type=Path, help='private file with one denylisted name or alias per line')
    args = parser.parse_args()
    owners = owner_pattern(args.owners)
    files = sorted({path for item in args.paths for path in
                    (item.glob('[0-9]*/*.txt') if item.is_dir() else [item])})
    if not files:
        parser.error('no ADT text files found')
    hits = 0
    for path in files:
        try:
            for line, label in scan_file(path, owners):
                print(f'{path}:{line}: {label}')
                hits += 1
        except (OSError, UnicodeError):
            print(f'{path}: unreadable or non-ASCII text')
            hits += 1
    print(f'{len(files)} files checked, {hits} hits')
    return bool(hits)


if __name__ == '__main__':
    raise SystemExit(main())
