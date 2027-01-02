#!/usr/bin/env python3
"""Compare real CLI predicates/formatting and assert VFSI traversal completed."""
import os
from pathlib import Path
import subprocess
import tempfile
target = Path(os.environ.get("CARGO_TARGET_DIR", Path(__file__).resolve().parents[1] / "target"))
binary = target / "debug/find"
with tempfile.TemporaryDirectory(prefix="vfsi-find-") as directory:
    root = Path(directory)
    (root / "sub").mkdir()
    (root / "sub/file").write_text("data")
    (root / "alias").symlink_to("sub")
    for profile in ("", "0", "true", "01"):
        result = subprocess.run(
            [str(binary), str(root), "-print"], capture_output=True, check=True,
            env=dict(os.environ, LC_ALL="C", VNFS_IMPL="local", VNFS_PROFILE=profile),
        )
        assert b"[profile]" not in result.stderr, result.stderr
    for expression in [["-printf", "%p %D %F %i %U %G %m %n %s\\n"], ["-maxdepth", "0"], ["-maxdepth", "0", "-sorted", "-print"], ["-depth"], ["-name", "sub", "-prune", "-o", "-print"], ["-size", "4c"]]:
        results = []
        for mode in ["off", "local"]:
            result = subprocess.run([str(binary), str(root), *expression], capture_output=True,
                env=dict(os.environ, LC_ALL="C", VNFS_IMPL=mode, VNFS_PROFILE="1"))
            assert result.returncode == 0, result.stderr
            if "-maxdepth" in expression:
                assert result.stdout.splitlines() == [os.fsencode(root)], result.stdout
            if mode == "local":
                marker = b"reason=root_only" if "-maxdepth" in expression else b"find_walk_completed"
                assert marker in result.stderr, result.stderr
            results.append(sorted(result.stdout.splitlines()))
        assert results[0] == results[1], (expression,results)
    for expression in [["-print", "-quit"],
            ["-name", "file", "-print", "-quit"],
            ["-exec", "printf", "%s\\n", "{}", "+"]]:
        results = []
        for mode in ["off", "dummy"]:
            result = subprocess.run([str(binary), str(root), *expression], capture_output=True,
                env=dict(os.environ, LC_ALL="C", VNFS_IMPL=mode, VNFS_PROFILE="1"),
                timeout=15)
            assert result.returncode == 0, result.stderr
            if mode == "dummy" and "-quit" in expression:
                marker = b"reason=root_only" if expression == ["-print", "-quit"] else b"find_walk_stopped"
                assert marker in result.stderr, result.stderr
                assert b"find_walk_completed" not in result.stderr, result.stderr
            results.append(sorted(result.stdout.splitlines()))
        assert results[0] == results[1], (expression, results)
    results = []
    for mode in ["off", "dummy"]:
        result = subprocess.run([str(binary), "-L", str(root), "-maxdepth", "1", "-print"],
            capture_output=True, env=dict(os.environ, LC_ALL="C", VNFS_IMPL=mode, VNFS_PROFILE="1"),
            timeout=15)
        assert result.returncode == 0, result.stderr
        if mode == "dummy":
            assert b"find_fallback phase=admission reason=unsupported_mode matcher_effects=none" in result.stderr
        results.append(sorted(result.stdout.splitlines()))
    assert results[0] == results[1]
    for mode in ["off", "dummy"]:
        postorder = root / f"postorder-{mode}"
        postorder.mkdir()
        child = postorder / "child"
        child.touch()
        os.utime(postorder, (10, 10))
        result = subprocess.run(
            [str(binary), str(postorder), "-depth", "(", "-type", "f", "-delete",
                "-o", "-type", "d", "-mmin", "-1", "-print", ")"],
            capture_output=True,
            env=dict(os.environ, LC_ALL="C", VNFS_IMPL=mode, VNFS_PROFILE="1"),
            timeout=15)
        assert result.returncode == 0, result.stderr
        if mode == "dummy":
            assert b"reason=unsupported_mode" in result.stderr, result.stderr
        assert not child.exists()
        assert result.stdout.splitlines() == [os.fsencode(postorder)], result.stdout
    for mode in ["off", "dummy"]:
        siblings = root / f"hardlinks-{mode}"
        siblings.mkdir()
        first_link = siblings / "a-first"
        first_link.touch()
        second_link = siblings / "z-target"
        os.link(first_link, second_link)
        result = subprocess.run(
            [str(binary), str(siblings), "-sorted", "-name", "a-first", "-delete",
                "-o", "-name", "z-target", "-links", "1", "-print"],
            capture_output=True,
            env=dict(os.environ, LC_ALL="C", VNFS_IMPL=mode, VNFS_PROFILE="1"),
            timeout=15)
        assert result.returncode == 0, result.stderr
        if mode == "dummy":
            assert b"reason=unsupported_mode" in result.stderr, result.stderr
        assert not first_link.exists()
        assert result.stdout.splitlines() == [os.fsencode(second_link)], result.stdout
    for mode in ["off", "dummy"]:
        siblings = root / f"exec-{mode}"
        siblings.mkdir()
        (siblings / "a-first").touch()
        target_file = siblings / "z-target"
        target_file.touch()
        os.utime(target_file, (10, 10))
        result = subprocess.run(
            [str(binary), str(siblings), "-sorted", "-name", "a-first",
                "-exec", "touch", "-m", str(target_file), ";",
                "-o", "-name", "z-target", "-mmin", "-1", "-print"],
            capture_output=True,
            env=dict(os.environ, LC_ALL="C", VNFS_IMPL=mode, VNFS_PROFILE="1"),
            timeout=15)
        assert result.returncode == 0, result.stderr
        if mode == "dummy":
            assert b"reason=unsupported_mode" in result.stderr, result.stderr
        assert result.stdout.splitlines() == [os.fsencode(target_file)], result.stdout
    for mode in ["off", "dummy"]:
        siblings = root / f"fprint-{mode}"
        siblings.mkdir()
        (siblings / "a-first").touch()
        target_file = siblings / "z-target"
        result = subprocess.run(
            [str(binary), str(siblings), "-sorted", "-name", "a-first",
                "-fprint", str(target_file), "-o", "-name", "z-target",
                "-size", "+0c", "-print"],
            capture_output=True,
            env=dict(os.environ, LC_ALL="C", VNFS_IMPL=mode, VNFS_PROFILE="1"),
            timeout=15)
        assert result.returncode == 0, result.stderr
        if mode == "dummy":
            assert b"reason=unsupported_mode" in result.stderr, result.stderr
        assert target_file.read_bytes().splitlines() == [os.fsencode(siblings / "a-first")]
        assert result.stdout.splitlines() == [os.fsencode(target_file)], result.stdout
    for alias in (False, True):
        for mode in ["off", "dummy"]:
            siblings = root / f"stdout-{alias}-{mode}"
            siblings.mkdir()
            first = siblings / "a-first"
            first.touch()
            target_file = siblings / "z-target"
            target_file.touch()
            output = target_file
            if alias:
                output = root / f"stdout-link-{mode}"
                os.link(target_file, output)
            for filter_args in ([], ["-o", "-name", "z-target", "-size", "+0c", "-print"]):
                with output.open("wb") as stream:
                    result = subprocess.run(
                        [str(binary), str(siblings), "-sorted", "-name", "a-first", "-print", *filter_args],
                        stdout=stream, stderr=subprocess.PIPE,
                        env=dict(os.environ, LC_ALL="C", VNFS_IMPL=mode, VNFS_PROFILE="1"),
                        timeout=15)
                assert result.returncode == 0, result.stderr
                if mode == "dummy":
                    marker = b"reason=unsupported_mode" if filter_args else b"find_walk_completed"
                    assert marker in result.stderr, result.stderr
                expected = [os.fsencode(first)]
                if filter_args:
                    expected.append(os.fsencode(target_file))
                assert output.read_bytes().splitlines() == expected
    if os.geteuid() != 0:
        for mode in ["off", "dummy"]:
            siblings = root / f"stderr-{mode}"
            siblings.mkdir()
            blocked = siblings / "a-blocked"
            blocked.mkdir()
            blocked.chmod(0)
            try:
                target_file = siblings / "z-target"
                with target_file.open("wb") as stream:
                    result = subprocess.run(
                        [str(binary), str(siblings), "-sorted", "-name", "z-target",
                            "-size", "+0c", "-print"],
                        stdout=subprocess.PIPE, stderr=stream,
                        env=dict(os.environ, LC_ALL="C", VNFS_IMPL=mode),
                        timeout=15)
                assert result.returncode == 1, target_file.read_bytes()
                assert os.fsencode(blocked) in target_file.read_bytes()
                assert result.stdout.splitlines() == [os.fsencode(target_file)]
            finally:
                blocked.chmod(0o700)
    access_times = root / "access-times"
    access_times.mkdir()
    (access_times / "child").touch()
    access_output = []
    for mode in ["off", "dummy"]:
        # Relatime updates this deliberately old directory access time on
        # readdir. Noatime mounts still exercise admission and parity.
        os.utime(access_times, (10, 10))
        result = subprocess.run(
            [str(binary), str(access_times), "-depth", "-type", "d", "-amin", "-1", "-print"],
            capture_output=True,
            env=dict(os.environ, LC_ALL="C", VNFS_IMPL=mode, VNFS_PROFILE="1"),
            timeout=15)
        assert result.returncode == 0, result.stderr
        if mode == "dummy":
            assert b"reason=unsupported_mode" in result.stderr, result.stderr
        access_output.append(result.stdout.splitlines())
    assert access_output[0] == access_output[1], access_output
    old_reference = root / "birth-reference"
    old_reference.touch()
    os.utime(old_reference, (10, 10))
    birth_output = []
    for mode in ["off", "dummy"]:
        result = subprocess.run(
            [str(binary), str(access_times), "-type", "f", "-newermB", str(old_reference), "-print"],
            capture_output=True,
            env=dict(os.environ, LC_ALL="C", VNFS_IMPL=mode, VNFS_PROFILE="1"),
            timeout=15)
        if mode == "dummy":
            assert b"reason=unsupported_mode" in result.stderr, result.stderr
        diagnostics = [line for line in result.stderr.splitlines() if not line.startswith(b"[profile]")]
        birth_output.append((result.returncode, result.stdout, diagnostics))
    assert birth_output[0] == birth_output[1], birth_output
    deep = root / "deep"
    deepest = deep.joinpath(*(["d"] * 130))
    deepest.mkdir(parents=True)
    sentinel = deepest / "sentinel"
    sentinel.touch()
    for depth_args in ([], ["-maxdepth", "128"], ["-maxdepth", "131"]):
        for mode in ["off", "dummy"]:
            result = subprocess.run(
                [str(binary), str(deep), *depth_args, "-name", "sentinel", "-print"],
                capture_output=True,
                env=dict(os.environ, LC_ALL="C", VNFS_IMPL=mode, VNFS_PROFILE="1"),
                timeout=15)
            assert result.returncode == 0, result.stderr
            if mode == "dummy":
                assert b"find_walk_completed" in result.stderr, result.stderr
            expected = [] if depth_args == ["-maxdepth", "128"] else [os.fsencode(sentinel)]
            assert result.stdout.splitlines() == expected, result.stdout
print("find VFSI metadata, pruning, and activation checks passed")

if os.geteuid() == 0:
    print("Permission-denied CLI regression requires an unprivileged user")
else:
    with tempfile.TemporaryDirectory(prefix="vfsi-find-recovery-") as directory:
        root = Path(directory) / "tree"
        denied = root / "a-denied"
        readable = root / "z-readable"
        denied.mkdir(parents=True)
        readable.mkdir()
        (denied / "hidden").write_text("not visible")
        (readable / "file").write_text("visible")
        denied.chmod(0)
        try:
            for expression in [[], ["-depth"], ["-exec", "sh", "-c",
                    'printf "%s\\n" "$1" >> "$2"', "sh", "{}", "LOG", ";", "-print"]]:
                outputs = []
                for mode in ["off", "dummy"]:
                    log = Path(directory) / f"effects-{mode}"
                    args = [str(log) if x == "LOG" else x for x in expression]
                    result = subprocess.run([str(binary), str(root), *args], capture_output=True,
                        env=dict(os.environ, LC_ALL="C", VNFS_IMPL=mode, VNFS_PROFILE="1"),
                        timeout=15)
                    assert result.returncode == 1, (mode, expression, result.stderr)
                    diagnostic_lines = [line for line in result.stderr.splitlines()
                                        if not line.startswith(b"[profile]")]
                    assert diagnostic_lines == [
                        b"find: '" + os.fsencode(denied) + b"': Permission denied",
                    ], result.stderr
                    assert os.fsencode(readable / "file") in result.stdout, result.stdout
                    if mode == "dummy":
                        marker = (b"reason=unsupported_mode" if "-exec" in expression
                                  else b"find_walk_completed_with_errors")
                        assert marker in result.stderr, result.stderr
                    outputs.append((sorted(result.stdout.splitlines()),
                        sorted(log.read_bytes().splitlines()) if log.exists() else []))
                assert outputs[0] == outputs[1], (expression, outputs)
            print("Unreadable child, readable sibling, postorder and matcher side-effect parity passed")
        finally:
            denied.chmod(0o700)
