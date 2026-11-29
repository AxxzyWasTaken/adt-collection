# Collection of Apple Silicon Device Trees

The trees are stored as `KIND/MACOS_VERSION/SOC-BOARD.txt`, for example
`live/27.2/t6050-k114s.txt`.

- `live/` trees were dumped from a running Mac. They show what the hardware
  and iBoot actually hand the OS, which is what matters for drivers. The OS
  loader (the boot stub's iBoot/mBoot, `chosen/firmware-version`) builds the
  tree, so its release names the directory, not the system firmware's. A Mac
  booting Linux from a macOS 13.5 stub files under `live/13.5/`.
- `extracted/` trees were read from a macOS restore image. They fill in boards
  and releases nobody has dumped live yet. They use the macOS version of the
  restore image.

When both exist for a board and release, prefer the live tree.

## Redaction

Install the dependency with `python3 -m pip install -r tools/requirements.txt`.
From the repository root, run `tools/adt-dump` to read the live ADT from
`/proc/device-tree-adt`. For an existing binary, use
`tools/adt-dump --from-file INPUT.bin`. To read from a local Aura or Graviton
proxy, put its proxyclient on `PYTHONPATH`, set `AURADEVICE` or `M1N1DEVICE` to
the serial character device, and run `tools/adt-dump --from-proxy`. Raw input
stays in memory during a live export.

The tool preserves allowlisted hardware facts and replaces other property
values with length-matched zeroes. Syscfg references retain their key and
declared length when known. Unrecognized labels get local placeholders.
Use `tools/adt-dump --check FILE` to validate an existing dump. For local
review, add `--owners PRIVATE_NAMES` to check a private list of names and aliases.

Keep source captures, owner-name lists and provenance records private. Review
every dump for identifying data before sharing it.

## License

The trees describe uncopyrightable hardware facts. The UNLICENSE dedicates
them to the public domain. The tools are licensed under GPL-2.0-or-later and
use the ADT printer from GravityLinux's adt-collection.
