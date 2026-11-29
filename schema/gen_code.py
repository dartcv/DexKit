import os
import re
import subprocess
from pathlib import Path
import shutil
import tempfile

SCHEMA_DIR = Path(__file__).resolve().parent
os.chdir(SCHEMA_DIR)
FLATC_VERSION = "23.5.26"
local_flatc = next((path for path in (SCHEMA_DIR / "flatc", SCHEMA_DIR / "flatc.exe") if path.is_file()), None)
FLATC = os.environ.get("FLATC") or (str(local_flatc) if local_flatc else shutil.which("flatc"))
if not FLATC:
    raise SystemExit(f"flatc {FLATC_VERSION} is required; place it in schema/ or set FLATC.")
version = subprocess.check_output([FLATC, "--version"], text=True).strip()
if version != f"flatc version {FLATC_VERSION}":
    raise SystemExit(f"Expected flatc {FLATC_VERSION}, found: {version}")

KOTLIN_OUT_DIR = '../dexkit/src/main/java/org/luckypray'
KOTLIN_ALIAS_OUT_DIR = '../dexkit/src/main/java/org/luckypray/dexkit'
CPP_OUT_DIR = '../Core/dexkit/include/schema'
RUST_OUT_DIR = '../rust/dexkit-core/src/schema'


files = []
for dir, _, _files in os.walk('./fbs'):
    for file in _files:
        if file.endswith('.fbs'):
            path = os.path.join(dir, file)
            files.append(path)

# kotlin
subprocess.run([FLATC, '--kotlin', '--gen-mutable', '-o', KOTLIN_OUT_DIR] + sorted(files), check=True)
for dir, _, _files in os.walk(f"{KOTLIN_OUT_DIR}/dexkit/schema"):
    class_list = []
    for file in _files:
        class_list.append(file.replace('.kt', ''))
    class_list = sorted(class_list)
    for file in _files:
        file_path = os.path.join(dir, file)
        with open(file_path, 'rb') as f:
            content = f.read()
        content = content.replace(b'package dexkit.schema', b'package org.luckypray.dexkit.schema')
        content = content.replace(b'dexkit.schema.', b'')
        content = content.replace(b'\nclass ', b'\ninternal class ')
        for v in class_list:
            lines = []
            for line in content.splitlines():
                if b'const val' not in line:
                    line = re.sub(f'(?<!\w){v}(?!\w)'.encode(), f'`-{v}`'.encode(), line)
                lines.append(line)
            content = b'\n'.join(lines)
        with open(file_path, 'wb') as f:
            f.write(content)
    with open(f'{KOTLIN_ALIAS_OUT_DIR}/Alias.kt', 'wb') as f:
        f.write(b'package org.luckypray.dexkit\n\n')
        for v in class_list:
            f.write(f'internal typealias Inner{v} = org.luckypray.dexkit.schema.`-{v}`\n'.encode())
        f.write(b'\n')

# c++
subprocess.run([FLATC, '--cpp', '--cpp-std', 'c++17', '--scoped-enums', '--no-emit-min-max-enum-values', '-o', CPP_OUT_DIR] + sorted(files), check=True)

# rust
# flatc 23.5.26 refuses to generate Rust for vectors of unions. The wire format of a vector
# of unions is two parallel vectors (`<name>_type: [ubyte]` followed by `<name>: [offset]`),
# so the Rust schema copy rewrites each `<name>: [Union]` field into exactly that pair, using
# an empty `UnionVectorElement` table as the generic offset target. Field order, and thus
# vtable slots, stay identical to the original schema.
UNION_RE = re.compile(r'^\s*union\s+(\w+)', re.MULTILINE)
unions = set()
for path in files:
    with open(path, 'r', encoding='utf-8') as f:
        unions.update(UNION_RE.findall(f.read()))
UNION_VEC_RE = re.compile(r'^(\s*)(\w+)\s*:\s*\[\s*(\w+)\s*\]\s*;', re.MULTILINE)


def _rewrite_union_vectors(match):
    indent, name, elem = match.groups()
    if elem not in unions:
        return match.group(0)
    return f'{indent}{name}_type: [ubyte];\n{indent}{name}: [UnionVectorElement];'


os.makedirs(RUST_OUT_DIR, exist_ok=True)
for stale in Path(RUST_OUT_DIR).glob('*_generated.rs'):
    stale.unlink()
with tempfile.TemporaryDirectory() as tmp:
    for path in sorted(files):
        with open(path, 'r', encoding='utf-8') as f:
            original = f.read()
        content = UNION_VEC_RE.sub(_rewrite_union_vectors, original)
        if content != original:
            content = 'include "union_vector_element.fbs";\n' + content
        with open(os.path.join(tmp, os.path.basename(path)), 'w', encoding='utf-8', newline='\n') as f:
            f.write(content)
    with open(os.path.join(tmp, 'union_vector_element.fbs'), 'w', encoding='utf-8', newline='\n') as f:
        f.write('namespace dexkit.schema;\n\ntable UnionVectorElement {}\n')
    # A single umbrella schema yields one self-contained Rust file; generating the files
    # separately with --gen-all would duplicate every included type in each output.
    umbrella = os.path.join(tmp, 'schema.fbs')
    with open(umbrella, 'w', encoding='utf-8', newline='\n') as f:
        for path in sorted(files):
            f.write(f'include "{os.path.basename(path)}";\n')
    subprocess.run([FLATC, '--rust', '--gen-all', '-o', RUST_OUT_DIR, umbrella], check=True)
