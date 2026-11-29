import sys, subprocess, tempfile, os

def main():
    arch = sys.argv[1]  # "x64" or "x86"
    args = sys.argv[2:]
    expanded = []
    for a in args:
        if a.startswith('@'):
            with open(a[1:], 'r', encoding='utf-8') as f:
                expanded.extend(line.strip().strip('"') for line in f if line.strip())
        else:
            expanded.append(a)

    here = os.path.dirname(os.path.abspath(__file__))
    obj = os.path.join(here, f"win7_thunks_{arch}.o")
    cc = r"C:\msys64\mingw64\bin\x86_64-w64-mingw32-gcc.exe" if arch == "x64" else r"C:\msys64\mingw32\bin\i686-w64-mingw32-gcc.exe"

    new_args = [
        "-Wl,--allow-multiple-definition",
        "-Wl,--major-os-version,6",
        "-Wl,--minor-os-version,1",
        "-Wl,--major-subsystem-version,6",
        "-Wl,--minor-subsystem-version,1",
    ]
    inserted = False
    for a in expanded:
        if not inserted and ("libstd-" in a or a.endswith(".rlib")):
            new_args.append(obj)
            inserted = True
        new_args.append(a)
    if not inserted:
        new_args.append(obj)
    new_args.extend(["-luser32", "-lgdi32", "-ladvapi32"])

    with tempfile.NamedTemporaryFile('w', delete=False, suffix='.rsp', encoding='utf-8') as tf:
        for a in new_args:
            tf.write('"' + a.replace('\\', '\\\\') + '"\n')
        rsp = tf.name

    try:
        r = subprocess.run([cc, '@' + rsp])
        sys.exit(r.returncode)
    finally:
        os.unlink(rsp)

if __name__ == "__main__":
    main()
