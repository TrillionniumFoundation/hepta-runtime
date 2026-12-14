# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Admit the current HIA Worker catalog without changing any retained source.

The default public graph previously admitted only its original catalog digest.
This successor changes the nine literal-table words containing that digest.
Every old public source is still checked in a private physical snapshot before
the unchanged historical readers run. The current builder is admitted by a
complete, reversible source transformation, not by a replacement historical pin.
"""
from __future__ import annotations

from pathlib import Path
import copy
import hashlib
import json
import re
import stat
import tempfile

PROFILE = "hepta.runtime.current-hia-catalog-config.v1"
AUTHOR_ROOT = "authoring/current_hia_catalog_v1"
PRIOR_MANIFEST = AUTHOR_ROOT + "/public_base/native/runtime_mcp_sources.json"
PRIOR_BUILDER = AUTHOR_ROOT + "/public_base/scripts/public_nine_build.py"
OLD_SOURCE = "native/config_validation_span_rea.hepta"
NEW_SOURCE = "native/config_validation_span_hia_catalog_v1.hepta"
COMPOSITION = "native/config_validation_span_hia_catalog_v1_composition.json"
CATALOG = "src/mcp/hia_tool_catalog.json"
OLD_DIGEST = "6ec74dddbffeef5270c5eebb0638c87a8f7a540f8f38b8703ef8e471af582393"
CURRENT_DIGEST = "bc2f7371ba118e25a99b76f4cd81ac99417e061ab4cf21c75f51ebc13efd7b26"
OLD_SOURCE_PIN = dict(bytes=410970, sha256="937c32bd8b99e6353e5aea181630889ac1444ba0ccf8062dfcd3753832aa8e94")
PRIOR_MANIFEST_PIN = dict(bytes=324359, sha256="a890e50040e5101278cae6323cff43bb76f8a1d297459c5d3affb0efaa54745b")
PRIOR_BUILDER_PIN = dict(bytes=44204, sha256="6ab24bf48a1e92ea94bd4373b08292b9f3a70333b4e55d4551f112fec42efe79")
CATALOG_PIN = dict(bytes=233965, sha256=CURRENT_DIGEST)
PRIOR_SOURCE_COUNT = 1539
LITERAL_RANGE = (24865, 24929)
ORIGINAL_CONTROLS = {
    "tests/hia_native/config_span/semantic.py": dict(bytes=12912, sha256="e077d026580442aecb5e8f88815270585aced58b31bdaddc0f43e5da2f6bdb6a"),
    "tests/hia_native/config_semantics_cases.py": dict(bytes=12309, sha256="f5115730d8c6f05611371dab40ad3c23c589ac081e45b0571ee4db086a58fe01"),
    "tests/hia_native/config_typed_cases.py": dict(bytes=6036, sha256="0446d2d61b67c92ff2206a32035d6d9e019a55c9752d488c78a486ef59a3581e"),
    "tests/hia_native/config_runtime_original_output.txt.gz": dict(bytes=44442, sha256="f5877a95b5b85496f94769dcbb1f53ff28acc08dcb70dab0239fade81df7fe0d"),
    "scripts/config_schema.py": dict(bytes=5675, sha256="08d824139f405928b7f30f264158d4756d67daf7d8997aa97bff6e5b0601a6dc"),
}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def identity(raw):
    return dict(bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest())


def encoded(value):
    return (json.dumps(value, sort_keys=True, indent=2) + "\n").encode()


def source_paths():
    return [PRIOR_MANIFEST, PRIOR_BUILDER, OLD_SOURCE, NEW_SOURCE, COMPOSITION,
            CATALOG, "scripts/hia_native_current_catalog.py",
            AUTHOR_ROOT + "/author.py", AUTHOR_ROOT + "/README.md",
            "tests/hia_native/test_current_hia_catalog.py",
            "tests/hia_native/current_hia_catalog_native.py", *ORIGINAL_CONTROLS]


def checked_bytes(root, name, expected=None):
    relative = Path(name)
    require(not relative.is_absolute() and ".." not in relative.parts
            and relative.as_posix() == name, "current catalog source path escaped")
    path = root / relative
    require(path.is_file() and not path.is_symlink() and path.resolve() == path,
            "current catalog source is not a regular physical file: " + name)
    raw = path.read_bytes()
    if expected is not None:
        require(identity(raw) == expected, "current catalog source identity differs: " + name)
    return raw


def derive_source(original):
    """Replace only the admitted literal's bytes, including its two edge words."""
    require(identity(original) == OLD_SOURCE_PIN, "complete prior validator source differs")
    text = original.decode("utf-8")
    marker = "fn f57(v0:mutbuf) -> (u64) effects(read,write,trap) entry(b0)\n"
    require(text.count(marker) == 1, "prior literal installation function differs")
    begin = text.index(marker)
    end = text.index("\nend\n", begin) + len("\nend\n")
    function = text[begin:end]
    # The neighboring bytes belong to other literals and must survive exactly.
    old_words = b"o" + OLD_DIGEST.encode("ascii") + b'{\n  "ho'
    new_words = b"o" + CURRENT_DIGEST.encode("ascii") + b'{\n  "ho'
    require(len(old_words) == len(new_words) == 72, "literal edge extent differs")
    changes = []
    for offset in range(0, 72, 8):
        address = 24864 + offset
        before = int.from_bytes(old_words[offset:offset + 8], "little")
        after = int.from_bytes(new_words[offset:offset + 8], "little")
        pattern = (r'(?P<address>  (?P<at>v\d+):u64 = const\(\) \{"value":'
                   + str(address) + r'\}\n)(?P<value>  (?P<word>v\d+):u64 = const\(\) '
                   + r'\{"value":' + str(before) + r'\}\n)'
                   + r'(?P<call>  v\d+:u64 = call\(v0,(?P=at),(?P=word)\) '
                   + r'\{"function":"f77"\}\n)')
        matches = list(re.finditer(pattern, function))
        require(len(matches) == 1, "prior catalog literal word differs: " + str(address))
        match = matches[0]
        old_line = match["value"]
        new_line = old_line.replace(str(before), str(after))
        require(function.count(old_line) == 1, "ambiguous catalog constant")
        function = function.replace(old_line, new_line, 1)
        changes.append(dict(address=address, function="f57", block="b0",
                            output=match["word"], before=before, after=after,
                            old_line=old_line, new_line=new_line))
    generated = (text[:begin] + function + text[end:]).encode()
    inverse = generated.decode()
    for change in reversed(changes):
        require(inverse.count(change["new_line"]) == 1, "ambiguous inverse catalog constant")
        inverse = inverse.replace(change["new_line"], change["old_line"], 1)
    require(inverse.encode() == original, "complete validator inverse differs")
    return generated, changes


def derive_builder(original):
    require(identity(original) == PRIOR_BUILDER_PIN, "complete prior public builder differs")
    changes = [
        ("from public_full_catalog_build import source_paths as catalog_source_paths, build_image as build_catalog_image\n",
         "from public_full_catalog_build import source_paths as catalog_source_paths, build_image as build_catalog_image\n"
         "from hia_native_current_catalog import (source_paths as current_catalog_source_paths,\n"
         "    verify_current as verify_current_catalog, verify_prior as verify_prior_catalog_graph,\n"
         "    build_prior_dependencies as build_prior_catalog_dependencies)\n"),
        ("    ('validation', 'config_validation_span_rea', 'history.v1'),\n",
         "    ('validation', 'config_validation_span_hia_catalog_v1', 'history.v1'),\n"),
        ("def source_check(root: Path) -> dict:\n    verify_public_base(root)\n",
         "def source_check(root: Path) -> dict:\n"
         "    current_catalog = verify_current_catalog(root)\n"
         "    verify_prior_catalog_graph(root, verify_public_base)\n"),
        ("*catalog_source_paths(root),\n", "*catalog_source_paths(root), *current_catalog_source_paths(),\n"),
        ("    return {'manifest_sha256': sha(raw), 'files': binding['sources']}\n",
         "    return {'manifest_sha256': sha(raw), 'files': binding['sources'],\n"
         "            'current_hia_catalog': current_catalog}\n"),
        ("    read_images, read_build = read_build_images(root, build, folder)\n",
         "    read_images, read_build = build_prior_catalog_dependencies(\n"
         "        root, build, folder, read_build_images, verify_public_base)\n"),
    ]
    current = original.decode()
    for old, new in changes:
        require(current.count(old) == 1, "prior public builder anchor differs")
        current = current.replace(old, new, 1)
    inverse = current
    for old, new in reversed(changes):
        require(inverse.count(new) == 1, "current public builder inverse anchor differs")
        inverse = inverse.replace(new, old, 1)
    require(inverse.encode() == original, "complete public builder inverse differs")
    return current.encode()


def verify_current(root):
    root = Path(root).resolve(strict=True)
    original = checked_bytes(root, OLD_SOURCE, OLD_SOURCE_PIN)
    catalog = checked_bytes(root, CATALOG, CATALOG_PIN)
    for name, expected in ORIGINAL_CONTROLS.items():
        checked_bytes(root, name, expected)
    generated, changes = derive_source(original)
    require(checked_bytes(root, NEW_SOURCE) == generated, "complete current validator derivation differs")
    builder = checked_bytes(root, PRIOR_BUILDER, PRIOR_BUILDER_PIN)
    require(checked_bytes(root, "scripts/public_nine_build.py") == derive_builder(builder),
            "complete current public builder derivation differs")
    checked_bytes(root, PRIOR_MANIFEST, PRIOR_MANIFEST_PIN)
    composition = json.loads(checked_bytes(root, COMPOSITION))
    required = dict(schema=PROFILE, source=identity(generated), baseline=OLD_SOURCE_PIN,
                    catalog=dict(path=CATALOG, **CATALOG_PIN), previous_catalog_sha256=OLD_DIGEST,
                    literal_range=list(LITERAL_RANGE), constant_changes=changes,
                    whole_original_program_inverse_exact=True, changed_functions=["f57"])
    require(all(composition.get(key) == value for key, value in required.items()),
            "current catalog derivation metadata differs")
    require(composition.get("author") == identity(checked_bytes(root, AUTHOR_ROOT + "/author.py")),
            "current catalog author identity differs")
    tools = json.loads(catalog)["tools"]
    require(type(tools) is list and len(tools) == 11, "complete HIA Worker catalog extent differs")
    return dict(profile=PROFILE, source=identity(generated), catalog=CATALOG_PIN,
                previous_catalog_sha256=OLD_DIGEST, source_tool_count=len(tools),
                whole_original_program_inverse_exact=True,
                public_worker_dispatch_qualified=False)


def materialize_prior(root, view):
    """Capture every admitted prior byte before a reader or author uses it."""
    root = Path(root).resolve(strict=True)
    verify_current(root)
    manifest = json.loads(checked_bytes(root, PRIOR_MANIFEST, PRIOR_MANIFEST_PIN))
    sources = manifest.get("sources")
    require(type(sources) is dict and len(sources) == PRIOR_SOURCE_COUNT,
            "complete prior public source extent differs")
    require(sources.get("scripts/public_nine_build.py") == PRIOR_BUILDER_PIN,
            "prior public source did not bind the retained builder")
    observed = {}
    for name, expected in sources.items():
        selected = PRIOR_BUILDER if name == "scripts/public_nine_build.py" else name
        raw = checked_bytes(root, selected, expected)
        observed[selected] = expected
        destination = view / name
        require(not destination.exists(), "prior source snapshot must be fresh")
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_bytes(raw)
        # Original SSH source admission requires 0644, and the retained
        # assembler wrapper must stay executable even under an operator's 077.
        destination.chmod(stat.S_IMODE((root / selected).stat().st_mode))
    (view / "native/runtime_mcp_sources.json").write_bytes(
        checked_bytes(root, PRIOR_MANIFEST, PRIOR_MANIFEST_PIN))
    return sources, observed


def recheck_prior(root, view, sources, observed):
    for name, expected in sources.items():
        checked_bytes(view, name, expected)
    checked_bytes(view, "native/runtime_mcp_sources.json", PRIOR_MANIFEST_PIN)
    for name, expected in observed.items():
        checked_bytes(root, name, expected)


def verify_prior(root, original_verifier):
    """Execute every original reader against all 1,539 original source bytes."""
    root = Path(root).resolve(strict=True)
    with tempfile.TemporaryDirectory(prefix="hia-current-catalog-prior-") as temporary:
        view = Path(temporary).resolve()
        sources, observed = materialize_prior(root, view)
        original_verifier(view)
        recheck_prior(root, view, sources, observed)
    return dict(source_count=PRIOR_SOURCE_COUNT, whole_prior_source_bytes_checked=True,
                original_reader_completed=True, original_sources_before_after_equal=True)


def build_prior_dependencies(root, build, folder, original_builder, original_verifier):
    """Keep the original complete author reproduction in its original source domain.

    The 144 direct images are still built from the actual current checkout by
    public_nine_build. Only its unchanged packed I/O dependencies use this view;
    their old authors compare complete generated builder bytes as well as HIA.
    Keep the snapshot beside the build products so its evidence remains readable.
    """
    view = folder / "current-catalog-prior-public-source"
    view.mkdir(parents=True, exist_ok=False)
    sources, observed = materialize_prior(root, view)
    original_verifier(view)
    images, report = original_builder(view, build, folder)
    recheck_prior(root, view, sources, observed)
    current = verify_current(root)
    receipt = dict(schema=PROFILE + ".prior-build", profile=current["profile"],
                   source_root=str(view), source_binding=PRIOR_MANIFEST_PIN,
                   complete_source_count=PRIOR_SOURCE_COUNT,
                   complete_original_readers_and_authors_executed=True,
                   complete_sources_before_after_equal=True,
                   current_direct_member_source=NEW_SOURCE,
                   current_direct_member_source_identity=current["source"])
    (folder / "CURRENT_CATALOG_PRIOR_BUILD.json").write_bytes(encoded(receipt))
    report = {**report, "current_catalog_prior_source_projection": receipt}
    return images, report


def bind_sources(root):
    """Publish a new closure while retaining the complete original binding."""
    root = Path(root).resolve(strict=True)
    report = verify_current(root)
    original = json.loads(checked_bytes(root, PRIOR_MANIFEST, PRIOR_MANIFEST_PIN))
    value = copy.deepcopy(original)
    paths = set(original["sources"]) | set(source_paths())
    value["sources"] = {name: identity(checked_bytes(root, name)) for name in sorted(paths)}
    value["current_hia_catalog_config_extension"] = dict(
        **report, retained_public_source_binding=PRIOR_MANIFEST_PIN,
        retained_public_source_count=PRIOR_SOURCE_COUNT,
        replacement_member="validation", production_activated=False,
        old_path_removed=False, whole_runtime_replaced=False)
    return encoded(value)
