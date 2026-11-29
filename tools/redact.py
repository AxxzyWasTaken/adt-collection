#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Export a raw ADT to Gravity-style text using an allowlist of hardware facts."""

import argparse
from contextlib import redirect_stderr, redirect_stdout
import io
from pathlib import Path
import re

from adt import ADTNode, ADTNodeStruct
from scan import (BOARD, LABEL, SENSITIVE, SOC, VERSION, VERSION_FIELDS, byte_text,
                  indicators, numeric_value, owner_pattern, value_hits)

CELLS = {'#address-cells', '#size-cells', '#interrupt-cells', '#clock-cells',
         '#power-domain-cells', 'AAPL,phandle', 'linux,phandle', 'phandle',
         'interrupt-parent', 'clock-frequency', 'bus-frequency', 'timebase-frequency',
         'clock-id', 'clock-gate', 'power-gate', 'power-domain', 'reset-id',
         'board-id', 'chip-id', 'chip-epoch', 'hardware-version', 'device-id',
         'vendor-id', 'revision-id', 'num-cpus', 'cpu-id', 'cluster-id',
         'die-count', 'dram-type', 'dram-size', 'dram-vendor-id', 'dram-base',
         'secure-boot', 'display-scale', 'display-rotation', 'display-boot-rotation',
         'gpio-controller', 'interrupt-controller', 'dma-coherent', 'always-on'}
CELL_LISTS = {'reg', 'ranges', 'dma-ranges', 'assigned-addresses', 'cpu-impl-reg',
              'interrupts', 'interrupts-extended', 'interrupt-map', 'interrupt-map-mask',
              'clock-ids', 'clock-gates', 'power-gates', 'power-domains', 'clocks',
              'resets', 'clock-frequencies', 'clock-frequencies-nclk', 'pinmux', 'gpio-pins', 'gpio-ranges', 'dma-channels'}
STRINGS = {'compatible', 'device_type', 'status', 'model', 'platform-name',
           'target-type', 'target-sub-type', 'regulatory-model-number'}
CHOSEN = {'board-id', 'chip-id', 'chip-epoch', 'dram-type', 'dram-size',
          'dram-vendor-id', 'dram-base', 'secure-boot', 'display-scale',
          'display-rotation', 'display-boot-rotation', 'AAPL,phandle', '#address-cells'}
PRIVATE_NODES = {'options', 'iboot-syscfg', 'filesystems-props', 'aliases'}
COMMON_NODES = {'device-tree', 'chosen', 'arm-io', 'cpus', 'memory', 'product', 'options',
                'iboot-syscfg', 'filesystems-props', 'aliases'}
EXPLICIT_PRIVATE = {'unique-device-id', 'ecid', 'nonce', 'random-seed', 'vuid', 'rpnh',
                    'osenvironment', 'cl4-entropy', 'primary-calibration-matrix',
                    'serial-number', 'mlb-serial-number', 'config-number', 'model-number',
                    'boot-manifest-hash', 'sidp-rom-manifest-hash', 'sfr-manifest-hash',
                    'trusted-boot-policy-measurement', 'root-snapshot-name',
                    'system-volume-auth-blob', 'host-os-information', 'bootp-response',
                    'nvram-proxy-data', 'host-mac-address', 'device-mac-address',
                    'local-mac-address', 'region-info'}
TEMPLATE = re.compile(rb'syscfg/([A-Za-z0-9#_-]{4})(?:/(0x[0-9a-fA-F]+|[0-9]+))?(?:,.*)?\Z', re.S)
COMPAT = re.compile(r'[A-Za-z0-9][A-Za-z0-9_,.+-]{0,63}\Z')
MODEL = re.compile(r'(?:Mac(?:Book(?:Air|Pro)?|mini|Pro|Studio)?|iMac|VirtualMac)\d+,\d+\Z')
DEV_TYPE = re.compile(r'(?:bootrom|soc|cpu|memory|pci|pciex|serial|display|network|gpio|i2c|spmi|'
                      r'usb|audio|spi|nvme|timer|interrupt-controller|power-management)\Z')
STATUS = {'okay', 'ok', 'disabled', 'fail', 'reserved'}


def public_string(key, data, labels):
    if not data.endswith(b'\0'):
        return False
    try:
        strings = data.rstrip(b'\0').decode('ascii').split('\0')
    except UnicodeDecodeError:
        return False
    if key == 'compatible':
        return len(strings) <= 16 and all(s in labels['C'] and COMPAT.fullmatch(s) for s in strings)
    if len(strings) != 1:
        return False
    value = strings[0]
    if key == 'model':
        return bool(MODEL.fullmatch(value) or BOARD.fullmatch(value))
    if key == 'platform-name':
        return bool(SOC.fullmatch(value))
    if key == 'regulatory-model-number':
        return bool(re.fullmatch(r'A\d{4}', value))
    if key in {'target-type', 'target-sub-type'}:
        return bool(BOARD.fullmatch(value))
    if key == 'status':
        return value in STATUS
    if key == 'device_type':
        return bool(DEV_TYPE.fullmatch(value))
    return bool(VERSION.fullmatch(value))


def keep_value(path, key, data, labels):
    if SENSITIVE.search(key) or key in EXPLICIT_PRIVATE:
        return False
    if path[:1] == ('chosen',) and (len(path) != 1 or key not in CHOSEN | VERSION_FIELDS):
        return False
    if key in CELLS:
        return len(data) in (0, 4, 8)
    if key in CELL_LISTS:
        return len(data) <= 4096 and len(data) % 4 == 0
    return key in STRINGS | VERSION_FIELDS and public_string(key, data, labels)


def zero_value(prop, labels):
    if prop.size & 0x80000000:
        template = TEMPLATE.fullmatch(prop.value.rstrip(b'\0'))
        if template and template[1].decode() in labels['S']:
            key, length = (x.decode() if x else None for x in template.groups())
            suffix = f'/{length.lower()},zeroes/{length.lower()}' if length else ''
            return f'<< syscfg/{key}{suffix} >>'
    return f'zeroes({len(prop.value):#x})'


def approved_label(name, kind, labels, owners):
    return (name in labels[kind] and LABEL.fullmatch(name)
            and not set(indicators(name, owners)))


def read_labels(path):
    labels = {'N': set(COMMON_NODES), 'K': EXPLICIT_PRIVATE | VERSION_FIELDS, 'S': set(), 'C': set()}
    for line in path.read_text(encoding='ascii').splitlines():
        kind, name = line.split('\t', 1)
        labels[kind].add(name)
    return labels


def export(data, labels, owners):
    root = ADTNodeStruct.parse(data)

    def sanitize(node, path, index, private=False):
        name_prop = next(p for p in node.properties if p.name == 'name')
        original = name_prop.value.rstrip(b'\0').decode('ascii', errors='replace')
        if not path and original != 'device-tree':
            raise ValueError('input has no device-tree root')
        name = original if approved_label(original, 'N', labels, owners) else f'redacted-node-{index}'
        hidden = private or original in PRIVATE_NODES or name != original
        is_root = not path
        node_path = path if is_root else (*path, original)
        if is_root:
            node_path = ('device-tree',)
        relative_path = node_path[1:]
        safe_props = [{'name': 'name', 'size': len(name) + 1, 'value': name.encode() + b'\0'}]
        output = []
        used = {'name'}
        for i, prop in enumerate(node.properties):
            if prop.name == 'name':
                continue
            key = prop.name
            known = (not hidden or key in EXPLICIT_PRIVATE) and (
                approved_label(key, 'K', labels, owners) or
                bool(re.fullmatch(r'UnusedStringProperty\d*', key)))
            if not known or key in used:
                key = f'redacted-property-{i}'
                while key in used:
                    key += '-'
            used.add(key)
            zero = zero_value(prop, labels)
            keep = (known and not hidden and key == prop.name and
                    not prop.size & 0x80000000 and keep_value(relative_path, key, prop.value, labels))
            if keep:
                # Text inside a typed buffer is still subject to owner and identifier checks.
                if key not in STRINGS | VERSION_FIELDS:
                    keep = not any(indicators_in_bytes(prop.value, owners))
            if keep:
                safe_props.append(dict(prop))
            output.append((key, zero, keep))
        children, plans = [], []
        for i, child in enumerate(node.children):
            safe_child, plan = sanitize(child, node_path, i, hidden)
            children.append(safe_child)
            plans.append(plan)
        safe_node = {'property_count': len(safe_props), 'child_count': len(children),
                     'properties': safe_props, 'children': children}
        return safe_node, (name, output, plans)

    def render(node, plan, depth=0):
        name, props, plans = plan
        indent = '    ' * depth
        yield f'{indent}{name} {{'
        for key, value, keep in props:
            if keep:
                rendered = node._fmt_prop(key, node._properties[key])
                if rendered_value(key, rendered, labels) and not value_hits(key, rendered, owners):
                    value = rendered
            yield f'{indent}    {key} = {value}'
        yield ''
        for child, child_plan in zip(node, plans, strict=True):
            yield from render(child, child_plan, depth + 1)
        yield f'{indent}}}'

    safe_root, plan = sanitize(root, (), 0)
    sanitized = ADTNodeStruct.build(safe_root)
    # Upstream may print property bytes on a decoding error. Keep diagnostics local to memory.
    with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
        typed_root = ADTNode(ADTNodeStruct.parse(sanitized))
    return '\n'.join(render(typed_root, plan)) + '\n'


def rendered_value(key, rendered, labels):
    if key in CELLS | CELL_LISTS:
        return numeric_value(key, rendered)
    if key == 'compatible':
        return (rendered.startswith('[') and rendered.endswith(']') and
                all(token in labels['C'] for token in rendered[1:-1].split(', ')))
    if '\n' in rendered:
        return False
    try:
        value = bytes.fromhex(rendered) if re.fullmatch(r'(?:[a-f0-9]{2})+', rendered) else rendered.encode() + b'\0'
    except ValueError:
        return False
    return public_string(key, value, labels)


def indicators_in_bytes(data, owners):
    for decoded in byte_text(data):
        for run in re.findall(r'[\x20-\x7e]{4,}', decoded):
            yield from indicators(run, owners)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('input', type=Path)
    parser.add_argument('output', type=Path)
    parser.add_argument('--owners', type=Path, help='private file with one denylisted name or alias per line')
    args = parser.parse_args()
    try:
        labels = read_labels(Path(__file__).with_name('labels.tsv'))
        result = export(args.input.read_bytes(), labels, owner_pattern(args.owners))
        with args.output.open('x', encoding='ascii') as file:
            file.write(result)
    except Exception as exc:
        parser.exit(1, f'ADT export failed ({type(exc).__name__})\n')


if __name__ == '__main__':
    main()
