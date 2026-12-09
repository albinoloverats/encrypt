import hashlib
import os
import pathlib
import shutil
import stat
import subprocess
import sys
import tempfile

arm_app, intel_app, merged_app = map(pathlib.Path, sys.argv[1:])
required_architectures = {"arm64", "x86_64"}


def entries(root):
    return {path.relative_to(root) for path in root.rglob("*")}


arm_entries = entries(arm_app)
intel_entries = entries(intel_app)
if arm_entries != intel_entries:
    arm_only = sorted(path.as_posix() for path in arm_entries - intel_entries)
    intel_only = sorted(path.as_posix() for path in intel_entries - arm_entries)
    raise SystemExit(
        f"Bundle contents differ; arm64-only={arm_only}, x86_64-only={intel_only}"
    )


def sha256(path):
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for chunk in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.digest()


def architectures(path):
    result = subprocess.run(
        ["/usr/bin/lipo", "-archs", str(path)],
        check=True,
        capture_output=True,
        text=True,
    )
    return set(result.stdout.split())


def slice_for(path, arch, available, output):
    if len(available) == 1:
        return path
    subprocess.run(
        ["/usr/bin/lipo", "-thin", arch, str(path), "-output", str(output)],
        check=True,
    )
    return output


shutil.copytree(arm_app, merged_app, symlinks=True)
merged_count = 0

with tempfile.TemporaryDirectory() as temp_dir:
    temp_dir = pathlib.Path(temp_dir)
    for relative_path in sorted(arm_entries, key=lambda path: path.as_posix()):
        arm_path = arm_app / relative_path
        intel_path = intel_app / relative_path
        merged_path = merged_app / relative_path

        if arm_path.is_symlink() or intel_path.is_symlink():
            if not (arm_path.is_symlink() and intel_path.is_symlink()):
                raise SystemExit(f"Symlink mismatch at {relative_path}")
            if os.readlink(arm_path) != os.readlink(intel_path):
                raise SystemExit(f"Symlink targets differ at {relative_path}")
            continue

        arm_is_dir = arm_path.is_dir()
        intel_is_dir = intel_path.is_dir()
        if arm_is_dir or intel_is_dir:
            if not (arm_is_dir and intel_is_dir):
                raise SystemExit(f"Directory mismatch at {relative_path}")
            continue
        if not arm_path.is_file() or not intel_path.is_file():
            raise SystemExit(f"Missing regular file at {relative_path}")

        arm_description = subprocess.run(
            ["/usr/bin/file", "-b", str(arm_path)],
            check=True,
            capture_output=True,
            text=True,
        ).stdout
        intel_description = subprocess.run(
            ["/usr/bin/file", "-b", str(intel_path)],
            check=True,
            capture_output=True,
            text=True,
        ).stdout
        arm_is_macho = "Mach-O" in arm_description
        intel_is_macho = "Mach-O" in intel_description
        if arm_is_macho != intel_is_macho:
            raise SystemExit(f"Mach-O mismatch at {relative_path}")

        if not arm_is_macho:
            if sha256(arm_path) != sha256(intel_path):
                raise SystemExit(f"Non-binary bundle file differs at {relative_path}")
            continue

        arm_archs = architectures(arm_path)
        intel_archs = architectures(intel_path)
        if "arm64" not in arm_archs or "x86_64" not in intel_archs:
            raise SystemExit(
                f"Unexpected slices at {relative_path}: "
                f"arm64 build={sorted(arm_archs)}, x86_64 build={sorted(intel_archs)}"
            )

        arm_slice = slice_for(
            arm_path, "arm64", arm_archs, temp_dir / "arm64"
        )
        intel_slice = slice_for(
            intel_path, "x86_64", intel_archs, temp_dir / "x86_64"
        )
        merged_temp = temp_dir / "universal"
        subprocess.run(
            [
                "/usr/bin/lipo",
                "-create",
                str(arm_slice),
                str(intel_slice),
                "-output",
                str(merged_temp),
            ],
            check=True,
        )
        if architectures(merged_temp) != required_architectures:
            raise SystemExit(f"Failed to create universal binary at {relative_path}")
        os.chmod(merged_temp, stat.S_IMODE(arm_path.stat().st_mode))
        merged_temp.replace(merged_path)
        merged_count += 1

if merged_count == 0:
    raise SystemExit("No Mach-O files found in the application bundle")
print(f"Created universal slices for {merged_count} Mach-O files")
