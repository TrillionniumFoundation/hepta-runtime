def _environment_added_content(source):
    """Bind real absence to the opened parent inventory, never an empty file."""
    path = source / ENVIRONMENT_ADDED_FILE
    try:
        path.lstat()
    except FileNotFoundError:
        _, _, physical = _main_source_content(source, "src/mcp/runtime/jobs.rs")
        parent = next(row for row in physical["parents"] if row["path"] == "src/mcp/runtime")
        require(Path(ENVIRONMENT_ADDED_FILE).name not in parent["names"],
                "environment added source absence differs from its parent inventory")
        try:
            path.lstat()
        except FileNotFoundError:
            return None, {"absent": True}, {"file": None, "parents": physical["parents"]}
        raise ValueError("environment added source appeared during absence capture")
    return _main_source_content(source, ENVIRONMENT_ADDED_FILE)


def _environment_capture(source):
    result = {ENVIRONMENT_PRODUCT_MAP: _main_source_content(source, ENVIRONMENT_PRODUCT_MAP)}
    for name in ENVIRONMENT_PRODUCT_FILES:
        result[name] = (_environment_added_content(source) if name == ENVIRONMENT_ADDED_FILE
                        else _main_source_content(source, name))
    return result


def historical_environment_inputs(source):
    """Compose exactly 8ae's ten files with 0a's nine files and real absence.

    This returns historical admission bytes, not a product implementation or a
    qualification. The current source and every opened parent retain their own
    physical identities; generated preimages are recorded separately.
    """
    captured = _environment_capture(source)
    raw, identity, _ = captured[ENVIRONMENT_PRODUCT_MAP]
    require(identity == ENVIRONMENT_PRODUCT_MAP_PIN,
            "complete frozen explicit-environment input relation changed")
    relation = json.loads(raw)
    require(relation["schema"] == "hepta.runtime.explicit-environment-historical-input-relation.v1"
            and relation["current_product_source_commit"] == ENVIRONMENT_CURRENT_COMMIT
            and relation["historical_input_commit"] == ENVIRONMENT_PREVIOUS_COMMIT
            and relation["frozen_helper_relation"] == {"path": HELPER_PRODUCT_MAP, **HELPER_PRODUCT_MAP_PIN}
            and relation["frozen_main_relation"] == {"path": MAIN_PRODUCT_MAP, **MAIN_PRODUCT_MAP_PIN}
            and set(relation["files"]) == set(ENVIRONMENT_PRODUCT_FILES)
            and relation["historical_admission_only"] is True
            and all(relation[key] is False for key in ("current_product_qualified", "current_workflow_qualified",
                                                       "historical_pass_relabelled", "production_activated")),
            "explicit-environment input relation scope changed")
    actual = {name: captured[name][1] for name in ENVIRONMENT_PRODUCT_FILES}
    current = all(actual[name] == row["current"] for name, row in relation["files"].items())
    retained = all(actual[name] == row["historical_input"] for name, row in relation["files"].items())
    require(current != retained, "explicit-environment source tuple differs from the complete ten-file relation")
    restored = {}
    for name, row in relation["files"].items():
        data, identity, _ = captured[name]
        if name == ENVIRONMENT_ADDED_FILE:
            require(row["historical_input"] == {"absent": True}
                    and type(row["added_source"]) is str and row["added_source"]
                    and {**pin(row["added_source"].encode()), "mode": 0o644} == row["current"]
                    and (data is None if retained else data == row["added_source"].encode()),
                    "explicit-environment added-file whole inverse or forward differs")
            restored[name] = None
            continue
        previous = data
        if current:
            for edit in reversed(row["edits"]):
                before, after = edit["historical"].encode(), edit["current"].encode()
                require(after and type(edit["count"]) is int and edit["count"] > 0
                        and previous.count(after) == edit["count"],
                        "explicit-environment complete inverse occurrence differs")
                previous = previous.replace(after, before)
        require({**pin(previous), "mode": identity["mode"]} == row["historical_input"],
                "explicit-environment whole historical source differs")
        replay = previous
        for edit in row["edits"]:
            before, after = edit["historical"].encode(), edit["current"].encode()
            require(before and type(edit["count"]) is int and edit["count"] > 0
                    and replay.count(before) == edit["count"],
                    "explicit-environment complete forward occurrence differs")
            replay = replay.replace(before, after)
        require({**pin(replay), "mode": identity["mode"]} == row["current"]
                and (not current or replay == data), "explicit-environment whole forward source differs")
        restored[name] = previous
    require(_environment_capture(source) == captured,
            "explicit-environment source or relation changed at terminal readback")
    return restored, {"relation": captured[ENVIRONMENT_PRODUCT_MAP][1],
        "source_profile": "current-8ae0d76" if current else "retained-0a7727e",
        "current_product_source_commit": ENVIRONMENT_CURRENT_COMMIT if current else ENVIRONMENT_PREVIOUS_COMMIT,
        "relation_current_product_source_commit": ENVIRONMENT_CURRENT_COMMIT,
        "historical_input_commit": ENVIRONMENT_PREVIOUS_COMMIT,
        "current_files": actual,
        "historical_input_files": {name: row["historical_input"] for name, row in relation["files"].items()},
        "physical_input_custody": {name: captured[name][2] for name in captured},
        "historical_admission_only": True, "current_product_qualified": False,
        "current_workflow_qualified": False, "historical_pass_relabelled": False, "production_activated": False}


def _environment_inputs_for_mapping(source):
    """Keep original input domains separate; never let a current tuple fall back."""
    try:
        (source / ENVIRONMENT_PRODUCT_MAP).lstat()
    except FileNotFoundError:
        # Published old sources and the original retained controls have no new
        # relation. Any actual new file (or the added path, even empty) requires
        # the complete relation; the old reader may not normalize a mixed tuple.
        for name, expected in ENVIRONMENT_CURRENT_PINS.items():
            try:
                (source / name).lstat()
            except FileNotFoundError:
                continue
            raw, mode = regular(source, name)
            if name == ENVIRONMENT_ADDED_FILE or pin(raw) == {k: expected[k] for k in ("bytes", "sha256", "git_blob")}:
                raise ValueError("explicit-environment current source is missing its complete relation")
            if name not in ("src/mcp/runtime/jobs.rs", "src/mcp/hia_provider.rs", "src/mcp/hia_provider_tests.rs"):
                require({**pin(raw), "mode": mode} == ENVIRONMENT_PREVIOUS_PINS[name],
                        "explicit-environment unreviewed source cannot use the original domain")
        return {}, None
    return historical_environment_inputs(source)


