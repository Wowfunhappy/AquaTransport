#!/usr/bin/python
"""Stock-Python Mach-O and OpenSSL 0.9.8 manifest operations (Python 2.6+)."""

from __future__ import print_function

import hashlib
import os
import re
import struct
import sys

MH_DYLIB = 6
MH_EXECUTE = 2
LC_ID_DYLIB = 0x0d
LC_LOAD_DYLIB = 0x0c
LC_LOAD_WEAK_DYLIB = 0x80000018
LC_REEXPORT_DYLIB = 0x8000001f
LC_LOAD_UPWARD_DYLIB = 0x80000023
LC_UUID = 0x1b
LC_CODE_SIGNATURE = 0x1d
CANONICAL_ID = '/usr/lib/libssl.0.9.8.dylib'
DELEGATE_ID = '/usr/lib/libssl.0.9.8.apple'

THIN_MAGIC = {
    '\xce\xfa\xed\xfe': ('<', False), '\xfe\xed\xfa\xce': ('>', False),
    '\xcf\xfa\xed\xfe': ('<', True), '\xfe\xed\xfa\xcf': ('>', True),
}
FAT_MAGIC = {
    '\xca\xfe\xba\xbe': ('>', False), '\xbe\xba\xfe\xca': ('<', False),
    '\xca\xfe\xba\xbf': ('>', True), '\xbf\xba\xfe\ca': ('<', True),
}
# Register the little-endian fat64 magic explicitly for strict cross-version behavior.
FAT_MAGIC['\xbf\xba\xfe\xca'] = ('<', True)
FAT_MAGIC = dict((magic, layout) for magic, layout in FAT_MAGIC.items() if len(magic) == 4)
PPC_NAMES = {
    0: 'ppc', 1: 'ppc601', 3: 'ppc603', 4: 'ppc603e', 6: 'ppc604',
    7: 'ppc604e', 9: 'ppc750', 10: 'ppc7400', 11: 'ppc7450', 100: 'ppc970',
}


class Error(Exception):
    pass


def unpack(fmt, blob, offset):
    size = struct.calcsize(fmt)
    if offset < 0 or offset + size > len(blob):
        raise Error('truncated structure')
    return struct.unpack(fmt, blob[offset:offset + size])


def version(value):
    return '%d.%d.%d' % ((value >> 16) & 0xffff, (value >> 8) & 0xff, value & 0xff)


def cstring(blob, start, end):
    if start < 0 or start >= end or end > len(blob):
        raise Error('bad string range')
    nul = blob.find('\0', start, end)
    if nul < 0:
        raise Error('unterminated load-command string')
    value = blob[start:nul]
    try:
        value.decode('ascii')
    except UnicodeDecodeError:
        raise Error('non-ASCII load-command string')
    return value


def arch_name(cpu, subtype):
    base = subtype & 0x00ffffff
    if cpu == 7:
        return 'i386'
    if cpu == 0x01000007:
        return 'x86_64'
    if cpu == 18:
        if base not in PPC_NAMES:
            raise Error('unsupported PowerPC subtype %d' % base)
        return PPC_NAMES[base]
    if cpu == 0x01000012:
        if base == 0:
            return 'ppc64'
        if base == 100:
            return 'ppc970-64'
        raise Error('unsupported PowerPC64 subtype %d' % base)
    raise Error('unsupported CPU type %u' % cpu)


def parse_slice(blob, expected_cpu, expected_subtype):
    if blob[:4] not in THIN_MAGIC:
        raise Error('unsupported thin magic')
    endian, is64 = THIN_MAGIC[blob[:4]]
    header = 32 if is64 else 28
    if len(blob) < header:
        raise Error('truncated Mach-O header')
    cpu, subtype, filetype, ncmds, sizeofcmds = unpack(endian + 'IIIII', blob, 4)
    if cpu != expected_cpu or subtype != expected_subtype:
        raise Error('fat and thin architecture declarations differ')
    if header + sizeofcmds > len(blob):
        raise Error('load commands exceed slice')
    cursor = header
    result = {
        'cpu': cpu, 'subtype': subtype, 'arch': arch_name(cpu, subtype),
        'filetype': filetype, 'id': [], 'uuid': [], 'deps': [], 'sigs': [],
    }
    for unused in range(ncmds):
        cmd, cmdsize = unpack(endian + 'II', blob, cursor)
        if (cmdsize < 8 or cursor + cmdsize > header + sizeofcmds or
                cmdsize % (8 if is64 else 4)):
            raise Error('malformed load command')
        if cmd in (LC_ID_DYLIB, LC_LOAD_DYLIB, LC_LOAD_WEAK_DYLIB,
                   LC_REEXPORT_DYLIB, LC_LOAD_UPWARD_DYLIB):
            if cmdsize < 24:
                raise Error('short dylib command')
            nameoff, timestamp, current, compat = unpack(endian + 'IIII', blob, cursor + 8)
            item = (cstring(blob, cursor + nameoff, cursor + cmdsize),
                    version(compat), version(current), cmd)
            if cmd == LC_ID_DYLIB:
                result['id'].append(item)
            else:
                result['deps'].append(item)
        elif cmd == LC_UUID:
            if cmdsize != 24:
                raise Error('malformed UUID command')
            raw = unpack('16B', blob, cursor + 8)
            text = ''.join('%02X' % value for value in raw)
            result['uuid'].append('%s-%s-%s-%s-%s' %
                                  (text[:8], text[8:12], text[12:16],
                                   text[16:20], text[20:]))
        elif cmd == LC_CODE_SIGNATURE:
            if cmdsize != 16:
                raise Error('malformed code-signature command')
            dataoff, datasize = unpack(endian + 'II', blob, cursor + 8)
            if (not datasize or dataoff < header + sizeofcmds or
                    dataoff + datasize > len(blob)):
                raise Error('code-signature data is outside slice')
            result['sigs'].append((cursor, dataoff, datasize))
        cursor += cmdsize
    if cursor != header + sizeofcmds:
        raise Error('load-command size mismatch')
    return result


def parse_image(path):
    data = open(path, 'rb').read()
    if data[:4] in THIN_MAGIC:
        endian, is64 = THIN_MAGIC[data[:4]]
        cpu, subtype = unpack(endian + 'II', data, 4)
        ranges = [(cpu, subtype, 0, len(data), 12)]
    elif data[:4] in FAT_MAGIC:
        endian, fat64 = FAT_MAGIC[data[:4]]
        nfat = unpack(endian + 'I', data, 4)[0]
        entry_size = 32 if fat64 else 20
        if not nfat or 8 + nfat * entry_size > len(data):
            raise Error('malformed fat header')
        ranges = []
        for index in range(nfat):
            offset = 8 + index * entry_size
            if fat64:
                cpu, subtype, start, size, align, reserved = unpack(endian + 'IIQQII', data, offset)
                if reserved:
                    raise Error('nonzero fat64 reserved field')
            else:
                cpu, subtype, start, size, align = unpack(endian + 'IIIII', data, offset)
            if (not size or start < 8 + nfat * entry_size or start + size > len(data) or
                    align >= 31 or start % (1 << align)):
                raise Error('invalid fat slice range')
            for old_cpu, old_subtype, old_start, old_size, old_align in ranges:
                if start < old_start + old_size and old_start < start + size:
                    raise Error('overlapping fat slices')
            ranges.append((cpu, subtype, start, size, align))
    else:
        raise Error('not a Mach-O image')
    slices = []
    seen = set()
    for cpu, subtype, start, size, align in ranges:
        parsed = parse_slice(data[start:start + size], cpu, subtype)
        key = (cpu, subtype)
        if key in seen:
            raise Error('duplicate architecture')
        seen.add(key)
        parsed.update({'bytes': data[start:start + size], 'align': align})
        slices.append(parsed)
    return data, slices


UUID_RE = re.compile(r'^[0-9A-F]{8}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{12}$')
VERSION_RE = re.compile(r'^[0-9]+\.[0-9]+\.[0-9]+$')
SHA_RE = re.compile(r'^[0-9a-f]{64}$')


def bounded_decimal(value, maximum, nonzero=False):
    if not re.match(r'^[0-9]{1,10}$', value):
        raise Error('invalid bounded decimal')
    number = int(value)
    if number > maximum or (nonzero and number == 0):
        raise Error('bounded decimal is out of range')
    return number


def valid_version(value):
    if not VERSION_RE.match(value):
        return False
    parts = value.split('.')
    try:
        bounded_decimal(parts[0], 65535)
        bounded_decimal(parts[1], 255)
        bounded_decimal(parts[2], 255)
    except Error:
        return False
    return True


def parse_slice_specs(value):
    result = []
    seen_arch = set()
    seen_cpu = set()
    for raw in value.split(';'):
        parts = raw.split('|')
        if len(parts) not in (5, 8):
            raise Error('slice record must have 5 or 8 fields')
        arch, cpu_text, subtype_text, uuid, presence = parts[:5]
        if not re.match(r'^[A-Za-z0-9_-]+$', arch):
            raise Error('invalid architecture name')
        if not UUID_RE.match(uuid):
            raise Error('invalid architecture identity')
        cpu = bounded_decimal(cpu_text, 0xffffffff)
        subtype = bounded_decimal(subtype_text, 0xffffffff)
        if arch != arch_name(cpu, subtype):
            raise Error('architecture name differs from CPU identity')
        if arch in seen_arch or (cpu, subtype) in seen_cpu:
            raise Error('duplicate manifest architecture')
        seen_arch.add(arch)
        seen_cpu.add((cpu, subtype))
        if presence == 'absent' and len(parts) == 5:
            signature = []
        elif presence == 'present' and len(parts) == 8:
            signature = [(bounded_decimal(parts[5], 0xffffffff),
                          bounded_decimal(parts[6], 0xffffffff),
                          bounded_decimal(parts[7], 0xffffffff, nonzero=True))]
        else:
            raise Error('invalid signature presence record')
        result.append({'arch': arch, 'cpu': cpu, 'subtype': subtype,
                       'uuid': uuid, 'signature': signature})
    if not result:
        raise Error('empty slice set')
    return result


def parse_dependencies(value):
    result = []
    for raw in value.split(';'):
        parts = raw.split('|')
        if (len(parts) != 3 or not parts[0].startswith('/') or
                not valid_version(parts[1]) or not valid_version(parts[2])):
            raise Error('invalid dependency record')
        result.append(tuple(parts))
    return result


def parse_manifest(path):
    records = []
    keys = set()
    for line_number, raw in enumerate(open(path, 'rb').read().splitlines(), 1):
        if not raw or raw.startswith('#'):
            continue
        fields = raw.split('\t')
        if len(fields) != 9 or any(field == '' for field in fields):
            raise Error('manifest line %d does not have 9 nonempty fields' % line_number)
        schema, product, build, sha, slices, install_name, compat, current, deps = fields
        if schema != 'openssl098-v2':
            raise Error('unknown manifest schema')
        if (not re.match(r'^[0-9]+\.[0-9]+\.[0-9]+$', product) or
                not re.match(r'^[A-Za-z0-9]+$', build) or not SHA_RE.match(sha) or
                install_name != CANONICAL_ID or not valid_version(compat) or
                not valid_version(current)):
            raise Error('invalid manifest identity fields')
        key = (product, build)
        if key in keys:
            raise Error('duplicate manifest product build')
        keys.add(key)
        records.append({'fields': fields, 'product': product, 'build': build,
                        'sha': sha, 'slices': parse_slice_specs(slices),
                        'id': install_name, 'compat': compat, 'current': current,
                        'deps': parse_dependencies(deps)})
    if not records:
        raise Error('empty manifest')
    return records


def select_record(path, product, build):
    selected = [record for record in parse_manifest(path)
                if record['product'] == product and record['build'] == build]
    if len(selected) != 1:
        raise Error('manifest does not have exactly one matching product build')
    return selected[0]


def support_status(path, product, build):
    records = parse_manifest(path)
    selected = [record for record in records
                if record['product'] == product and record['build'] == build]
    if len(selected) > 1:
        raise Error('manifest has duplicate product build')
    print('supported' if selected else 'unsupported')


def validate_image(role, record, path):
    data, slices = parse_image(path)
    if role == 'pristine' and hashlib.sha256(data).hexdigest() != record['sha']:
        raise Error('pristine checksum differs from manifest')
    specs = record['slices']
    if role == 'payload-facade':
        specs = [spec for spec in specs if spec['arch'] in ('i386', 'x86_64')]
    if [(item['cpu'], item['subtype']) for item in slices] != [
            (item['cpu'], item['subtype']) for item in specs]:
        raise Error('ordered slice set differs from manifest')
    stock_deps = record['deps']
    for image_slice, spec in zip(slices, specs):
        if image_slice['filetype'] != MH_DYLIB or len(image_slice['id']) != 1:
            raise Error('%s is not a dylib with exactly one ID' % spec['arch'])
        image_id, compat, current, id_command = image_slice['id'][0]
        expected_id = DELEGATE_ID if role == 'delegate' else CANONICAL_ID
        if image_id != expected_id or compat != record['compat'] or current != record['current']:
            raise Error('%s ID or versions differ' % spec['arch'])
        is_intel_facade = role in ('payload-facade', 'managed-facade') and spec['arch'] in ('i386', 'x86_64')
        if is_intel_facade:
            if image_slice['sigs']:
                raise Error('%s facade retains a signature' % spec['arch'])
            reexports = [dep for dep in image_slice['deps'] if dep[3] == LC_REEXPORT_DYLIB]
            if len(reexports) != 1 or reexports[0][0] != DELEGATE_ID:
                raise Error('%s facade does not re-export delegate' % spec['arch'])
            if [dep[0] for dep in image_slice['deps']] != [DELEGATE_ID, '/usr/lib/libSystem.B.dylib']:
                raise Error('%s facade dependencies differ' % spec['arch'])
        else:
            if image_slice['uuid'] != [spec['uuid']]:
                raise Error('%s UUID differs from manifest' % spec['arch'])
            deps = [(dep[0], dep[1], dep[2]) for dep in image_slice['deps']]
            if deps != stock_deps:
                raise Error('%s dependencies differ from manifest' % spec['arch'])
            expected_signature = [] if role == 'delegate' else spec['signature']
            if image_slice['sigs'] != expected_signature:
                raise Error('%s signature layout differs from manifest' % spec['arch'])
    return data, slices


def validate_helper(path):
    unused, slices = parse_image(path)
    if [item['arch'] for item in slices] != ['x86_64', 'i386']:
        raise Error('helper is not ordered x86_64,i386')
    if any(item['filetype'] != MH_EXECUTE for item in slices):
        raise Error('helper slice is not executable')


def compose(record, pristine_path, facade_path, output_path):
    unused, pristine = validate_image('pristine', record, pristine_path)
    unused, facade = validate_image('payload-facade', record, facade_path)
    pristine_by_arch = dict((item['arch'], item) for item in pristine)
    facade_by_arch = dict((item['arch'], item) for item in facade)
    chosen = []
    for spec in record['slices']:
        source = facade_by_arch.get(spec['arch']) if spec['arch'] in ('i386', 'x86_64') else pristine_by_arch.get(spec['arch'])
        if source is None:
            raise Error('missing composition slice %s' % spec['arch'])
        chosen.append(source)
    header_size = 8 + 20 * len(chosen)
    cursor = header_size
    entries = []
    body = []
    for item in chosen:
        alignment = 1 << item['align']
        start = (cursor + alignment - 1) & ~(alignment - 1)
        body.append(('pad', start - cursor))
        body.append(('data', item['bytes']))
        entries.append((item['cpu'], item['subtype'], start, len(item['bytes']), item['align']))
        cursor = start + len(item['bytes'])
    output = ['\xca\xfe\xba\xbe', struct.pack('>I', len(chosen))]
    for entry in entries:
        output.append(struct.pack('>IIIII', *entry))
    for kind, value in body:
        output.append('\0' * value if kind == 'pad' else value)
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    descriptor = os.open(output_path, flags, 0644)
    try:
        blob = ''.join(output)
        done = 0
        while done < len(blob):
            written = os.write(descriptor, blob[done:])
            if written <= 0:
                raise Error('short composition write')
            done += written
        os.fsync(descriptor)
    finally:
        os.close(descriptor)
    validate_image('managed-facade', record, output_path)


def write_slice(path, arch, output_path):
    unused, slices = parse_image(path)
    selected = [item for item in slices if item['arch'] == arch]
    if len(selected) != 1:
        raise Error('image does not contain exactly one %s slice' % arch)
    descriptor = os.open(output_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0644)
    try:
        blob = selected[0]['bytes']
        done = 0
        while done < len(blob):
            written = os.write(descriptor, blob[done:])
            if written <= 0:
                raise Error('short slice write')
            done += written
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def main(argv):
    if len(argv) < 2:
        raise Error('missing command')
    command = argv[1]
    if command == 'record' and len(argv) == 5:
        record = select_record(argv[2], argv[3], argv[4])
        print('\t'.join(record['fields']))
    elif command == 'support-status' and len(argv) == 5:
        support_status(argv[2], argv[3], argv[4])
    elif command == 'validate' and len(argv) == 7:
        record = select_record(argv[3], argv[4], argv[5])
        validate_image(argv[2], record, argv[6])
    elif command == 'validate-helper' and len(argv) == 3:
        validate_helper(argv[2])
    elif command == 'compose' and len(argv) == 8:
        record = select_record(argv[2], argv[3], argv[4])
        compose(record, argv[5], argv[6], argv[7])
    elif command == 'slice' and len(argv) == 5:
        write_slice(argv[2], argv[3], argv[4])
    elif command == 'architectures' and len(argv) == 3:
        unused, slices = parse_image(argv[2])
        print(' '.join(item['arch'] for item in slices))
    else:
        raise Error('invalid command or arguments')


if __name__ == '__main__':
    try:
        main(sys.argv)
    except (Error, IOError, OSError, ValueError), error:
        sys.stderr.write('openssl098-macho: %s\n' % error)
        sys.exit(1)
