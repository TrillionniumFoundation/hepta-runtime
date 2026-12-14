"""Exercise the current inode source projection without changing its inputs."""
from pathlib import Path
import argparse
import hashlib
import json
import shutil
import stat
import sys
import tempfile
import types

PREFIX = Path("tests/hia_native/historical_public58")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, required=True)
    parser.add_argument("--helper-sha256", required=True)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    source = args.source.absolute()
    path = source / PREFIX / "inode_source_projection.py"
    raw = path.read_bytes()
    if hashlib.sha256(raw).hexdigest() != args.helper_sha256:
        raise ValueError("complete inode source reader changed")
    module = types.ModuleType("inode_source_projection_controls")
    module.__file__ = str(path)
    exec(compile(raw, str(path), "exec"), module.__dict__)
    profile, current, retained = module.admit(source)
    holder = None
    if args.output is None:
        holder = tempfile.TemporaryDirectory(prefix="hia-inode-source-controls-")
        out = Path(holder.name)
    else:
        out = args.output.absolute()
        out.mkdir(parents=True, exist_ok=False)
    fixture = out / "current-fixture"
    fixture.mkdir()
    names = (set(current) | set(profile["current_native_sources"])
             | {module.BINDING, module.SELF.as_posix(), module.PROFILE.as_posix(),
                module.CONTROLS.as_posix()} | set(profile["entry_originals"])
             | {(module.FIXTURE / name).as_posix() for name in profile["fixture_files"]})
    for name in sorted(names):
        data, mode = module.regular(source, name)
        target = fixture / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
        target.chmod(mode)
        module.require(module.identity(fixture, name) == module.identity(source, name),
                       "complete control fixture copy differs: " + name)
    module.admit(fixture)
    original = module.snapshot(fixture)
    positive = module.project(fixture, out / "projected207")
    module.verify(fixture, out / "projected207")
    rows = []

    def rejected(name, change, restore, root=fixture):
        try:
            change()
            try:
                module.admit(root)
            except (ValueError, OSError) as error:
                rows.append(dict(name=name, refused=True, error_type=type(error).__name__, error=str(error)))
            else:
                raise AssertionError("source mutation was admitted: " + name)
        finally:
            restore()

    selectors = [name for name, row in current.items() if name.startswith("native/")
                 and row["sha256"] == "7e5ba17e08d71b0ce981c630ca5c6262e59eca31c663ce02126fdc82dc4b07ba"]
    module.require(len(selectors) == 1, "exact installed selector source required")
    bound_name = selectors[0]
    bound = fixture / bound_name
    original_bytes = bound.read_bytes()
    original_mode = stat.S_IMODE(bound.stat().st_mode)
    rejected("modified-current-source", lambda: bound.write_bytes(original_bytes + b"\n"),
             lambda: bound.write_bytes(original_bytes))
    rejected("current-source-mode", lambda: bound.chmod(original_mode ^ 0o111),
             lambda: bound.chmod(original_mode))
    held = out / "held-current-source"
    rejected("missing-current-source", lambda: bound.rename(held), lambda: held.rename(bound))
    binding = fixture / module.BINDING
    binding_bytes = binding.read_bytes()

    def coherent_change():
        changed = original_bytes + b"\n"
        bound.write_bytes(changed)
        value = json.loads(binding_bytes)
        value["sources"][bound_name] = dict(bytes=len(changed), sha256=hashlib.sha256(changed).hexdigest())
        binding.write_text(json.dumps(value, sort_keys=True, indent=2) + "\n")

    def coherent_restore():
        bound.write_bytes(original_bytes)
        binding.write_bytes(binding_bytes)

    rejected("rehashed-current-binding", coherent_change, coherent_restore)
    native_extra = fixture / "native/inode-projection-extra.hepta"
    rejected("unbound-native-source", lambda: native_extra.write_bytes(original_bytes),
             lambda: native_extra.unlink())
    owned_extra = fixture / "authoring/public_binary_inode/unbound.py"
    rejected("unbound-owned-source", lambda: owned_extra.write_bytes(b"pass\n"),
             lambda: owned_extra.unlink())
    old_name = module.MATERIALIZER
    old = fixture / module.FIXTURE / old_name
    old_bytes = old.read_bytes()
    rejected("modified-original-entry-fixture", lambda: old.write_bytes(old_bytes + b"\n"),
             lambda: old.write_bytes(old_bytes))
    fixture_extra = fixture / module.FIXTURE / "extra.bin"
    rejected("extra-original-fixture", lambda: fixture_extra.write_bytes(b"x"),
             lambda: fixture_extra.unlink())

    def bound_link():
        bound.rename(held)
        bound.symlink_to(held)

    def bound_unlink():
        bound.unlink()
        held.rename(bound)

    rejected("symbolic-current-source", bound_link, bound_unlink)
    alias = out / "current-symbolic-root"
    rejected("symbolic-current-root", lambda: alias.symlink_to(fixture, target_is_directory=True),
             lambda: alias.unlink(), alias)
    wrapper = fixture / module.MATERIALIZER
    wrapper_bytes = wrapper.read_bytes()
    rejected("modified-current-entry-wrapper", lambda: wrapper.write_bytes(wrapper_bytes + b"\n"),
             lambda: wrapper.write_bytes(wrapper_bytes))
    module.require(len(rows) == 11 and all(r["refused"] for r in rows), "complete original control domain")
    module.admit(fixture)
    module.require(module.snapshot(fixture) == original, "control fixture was not restored completely")
    module.verify(fixture, out / "projected207")
    module.admit(source)
    report = dict(schema="hepta.historical-public58.inode-source-controls.v1", status="PASS",
                  negative_controls=rows, negative_control_count=11,
                  complete_bound_fixture_sources=len(current), retained_bound_sources=len(retained),
                  copied_files=len(names), positive_projection=positive["status"],
                  complete_current_fixture_restored=True, product_inputs_unchanged=True,
                  source_scope="explicit source domains; full Git historical chain is a separate gate",
                  native_or_rust_executed=False, whole_runtime_replaced=False,
                  helper_sha256=args.helper_sha256)
    (out / "EVIDENCE.json").write_text(json.dumps(report, sort_keys=True, indent=2) + "\n")
    print("INODE_PROJECTION_CONTROLS_PASS " + json.dumps(report, sort_keys=True), flush=True)
    if holder is not None:
        holder.cleanup()


if __name__ == "__main__":
    main()
