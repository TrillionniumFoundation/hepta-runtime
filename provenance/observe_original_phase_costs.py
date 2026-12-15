"""Read original 70ff phase reports only; never execute a native image or product code."""
from pathlib import Path, PurePosixPath
from hashlib import sha1, sha256
import base64
import io
import json
import os
import time
import urllib.parse
import urllib.request
import zipfile

REPOSITORY = "TrillionniumFoundation/hepta-runtime"
ARTIFACT = {"id": 16822537203, "bytes": 66637240,
            "sha256": "a133e15c705d943a155021f65c7233947ae232d828319fafdb8bca43126de034",
            "git_blob": "0062fe0a74e179bdfb615094910cb0b2653abeea", "members": 2633}
ORIGINAL_RUN = 49418260662
ORIGINAL_JOB = 152111513861
LIMIT_SECONDS = 180
SELECTED = json.loads("[{\"path\":\"hia-common-cold.cold/qualification.evidence/phase-bulk-modified.json\",\"bytes\":238586,\"crc32\":3130758714,\"zip_mode\":33188},{\"path\":\"hia-common-cold.cold/qualification.evidence/phase-bulk-original.json\",\"bytes\":238593,\"crc32\":4116624878,\"zip_mode\":33188},{\"path\":\"hia-common-cold.cold/qualification.evidence/phase-capacity-modified.json\",\"bytes\":19972,\"crc32\":82925633,\"zip_mode\":33188},{\"path\":\"hia-common-cold.cold/qualification.evidence/phase-capacity-original.json\",\"bytes\":19973,\"crc32\":2377901212,\"zip_mode\":33188},{\"path\":\"hia-common-cold.cold/qualification.evidence/phase-cfg-modified.json\",\"bytes\":63297,\"crc32\":3625421546,\"zip_mode\":33188},{\"path\":\"hia-common-cold.cold/qualification.evidence/phase-cfg-original.json\",\"bytes\":63295,\"crc32\":240330966,\"zip_mode\":33188},{\"path\":\"hia-common-cold.cold/qualification.evidence/phase-chain-modified.json\",\"bytes\":4670151,\"crc32\":194644320,\"zip_mode\":33188},{\"path\":\"hia-common-cold.cold/qualification.evidence/phase-chain-original.json\",\"bytes\":4670140,\"crc32\":2169678851,\"zip_mode\":33188},{\"path\":\"hia-common-cold.cold/qualification.evidence/phase-cli-modified.json\",\"bytes\":46363,\"crc32\":244865668,\"zip_mode\":33188},{\"path\":\"hia-common-cold.cold/qualification.evidence/phase-cli-original.json\",\"bytes\":53306,\"crc32\":2993285543,\"zip_mode\":33188},{\"path\":\"hia-common-cold.cold/qualification.evidence/phase-effects-modified.json\",\"bytes\":275254,\"crc32\":2785068105,\"zip_mode\":33188},{\"path\":\"hia-common-cold.cold/qualification.evidence/phase-effects-original.json\",\"bytes\":275236,\"crc32\":1229182272,\"zip_mode\":33188},{\"path\":\"hia-common-cold.cold/qualification.evidence/phase-elf-modified.json\",\"bytes\":18003,\"crc32\":1128733810,\"zip_mode\":33188},{\"path\":\"hia-common-cold.cold/qualification.evidence/phase-elf-original.json\",\"bytes\":18005,\"crc32\":3915856220,\"zip_mode\":33188},{\"path\":\"hia-common-cold.cold/qualification.evidence/phase-exports-modified.json\",\"bytes\":163648,\"crc32\":4094881603,\"zip_mode\":33188},{\"path\":\"hia-common-cold.cold/qualification.evidence/phase-exports-original.json\",\"bytes\":163656,\"crc32\":4168338863,\"zip_mode\":33188},{\"path\":\"hia-common-cold.cold/qualification.evidence/phase-keyword-modified.json\",\"bytes\":113684,\"crc32\":2777254756,\"zip_mode\":33188},{\"path\":\"hia-common-cold.cold/qualification.evidence/phase-keyword-original.json\",\"bytes\":113678,\"crc32\":1349662158,\"zip_mode\":33188},{\"path\":\"hia-common-cold.cold/qualification.evidence/phase-loan-modified.json\",\"bytes\":162071,\"crc32\":3009438334,\"zip_mode\":33188},{\"path\":\"hia-common-cold.cold/qualification.evidence/phase-loan-original.json\",\"bytes\":162084,\"crc32\":3264393244,\"zip_mode\":33188},{\"path\":\"hia-common-cold.cold/qualification.evidence/phase-multi-modified.json\",\"bytes\":629288,\"crc32\":911949121,\"zip_mode\":33188},{\"path\":\"hia-common-cold.cold/qualification.evidence/phase-multi-original.json\",\"bytes\":629276,\"crc32\":3877667144,\"zip_mode\":33188},{\"path\":\"hia-common-cold.cold/qualification.evidence/phase-names-modified.json\",\"bytes\":564434,\"crc32\":784349231,\"zip_mode\":33188},{\"path\":\"hia-common-cold.cold/qualification.evidence/phase-names-original.json\",\"bytes\":564432,\"crc32\":1080564864,\"zip_mode\":33188},{\"path\":\"hia-common-cold.cold/qualification.evidence/phase-owned-modified.json\",\"bytes\":547505,\"crc32\":1695283679,\"zip_mode\":33188},{\"path\":\"hia-common-cold.cold/qualification.evidence/phase-owned-original.json\",\"bytes\":547513,\"crc32\":2999842326,\"zip_mode\":33188},{\"path\":\"hia-common-cold.cold/qualification.evidence/phase-resource-modified.json\",\"bytes\":38628,\"crc32\":2566069427,\"zip_mode\":33188},{\"path\":\"hia-common-cold.cold/qualification.evidence/phase-resource-original.json\",\"bytes\":38628,\"crc32\":2926523492,\"zip_mode\":33188},{\"path\":\"hia-common-cold.cold/qualification.evidence/phase-scalar-casts-modified.json\",\"bytes\":943699,\"crc32\":1686688766,\"zip_mode\":33188},{\"path\":\"hia-common-cold.cold/qualification.evidence/phase-scalar-casts-original.json\",\"bytes\":943694,\"crc32\":211924670,\"zip_mode\":33188},{\"path\":\"hia-common-cold.cold/qualification.evidence/phase-select-modified.json\",\"bytes\":215427,\"crc32\":419196776,\"zip_mode\":33188},{\"path\":\"hia-common-cold.cold/qualification.evidence/phase-select-original.json\",\"bytes\":215425,\"crc32\":2221861542,\"zip_mode\":33188},{\"path\":\"hia-common-cold.cold/qualification.evidence/phase-signed-modified.json\",\"bytes\":813819,\"crc32\":1222160630,\"zip_mode\":33188},{\"path\":\"hia-common-cold.cold/qualification.evidence/phase-signed-original.json\",\"bytes\":813780,\"crc32\":3880926734,\"zip_mode\":33188},{\"path\":\"hia-common-cold.cold/qualification.evidence/phase-tail-modified.json\",\"bytes\":34591,\"crc32\":1321297930,\"zip_mode\":33188},{\"path\":\"hia-common-cold.cold/qualification.evidence/phase-tail-original.json\",\"bytes\":34586,\"crc32\":1570334348,\"zip_mode\":33188},{\"path\":\"hia-common-cold.cold/qualification.evidence/reference-bulk.worker.json\",\"bytes\":254639,\"crc32\":2896502377,\"zip_mode\":33188},{\"path\":\"hia-common-cold.cold/qualification.evidence/reference-capacity.worker.json\",\"bytes\":9278,\"crc32\":3436143089,\"zip_mode\":33188},{\"path\":\"hia-common-cold.cold/qualification.evidence/reference-cfg.worker.json\",\"bytes\":346750,\"crc32\":1032928916,\"zip_mode\":33188},{\"path\":\"hia-common-cold.cold/qualification.evidence/reference-cli.worker.json\",\"bytes\":510608,\"crc32\":1213062741,\"zip_mode\":33188},{\"path\":\"hia-common-cold.cold/qualification.evidence/reference-core.worker.json\",\"bytes\":8260,\"crc32\":3135566379,\"zip_mode\":33188},{\"path\":\"hia-common-cold.cold/qualification.evidence/reference-effects.worker.json\",\"bytes\":607217,\"crc32\":3141930931,\"zip_mode\":33188},{\"path\":\"hia-common-cold.cold/qualification.evidence/reference-explicit-traps.worker.json\",\"bytes\":35581,\"crc32\":3221353122,\"zip_mode\":33188},{\"path\":\"hia-common-cold.cold/qualification.evidence/reference-exports.worker.json\",\"bytes\":841780,\"crc32\":3972235504,\"zip_mode\":33188},{\"path\":\"hia-common-cold.cold/qualification.evidence/reference-keyword.worker.json\",\"bytes\":1901737,\"crc32\":3200193424,\"zip_mode\":33188},{\"path\":\"hia-common-cold.cold/qualification.evidence/reference-loan.worker.json\",\"bytes\":186221,\"crc32\":358848763,\"zip_mode\":33188},{\"path\":\"hia-common-cold.cold/qualification.evidence/reference-multi.worker.json\",\"bytes\":1735748,\"crc32\":1672304754,\"zip_mode\":33188},{\"path\":\"hia-common-cold.cold/qualification.evidence/reference-names.worker.json\",\"bytes\":2528715,\"crc32\":972445354,\"zip_mode\":33188},{\"path\":\"hia-common-cold.cold/qualification.evidence/reference-resource.worker.json\",\"bytes\":18592,\"crc32\":2919641189,\"zip_mode\":33188},{\"path\":\"hia-common-cold.cold/qualification.evidence/reference-scalar-casts.worker.json\",\"bytes\":2991496,\"crc32\":3593355793,\"zip_mode\":33188},{\"path\":\"hia-common-cold.cold/qualification.evidence/reference-select.worker.json\",\"bytes\":173001,\"crc32\":3506084906,\"zip_mode\":33188},{\"path\":\"hia-common-cold.cold/qualification.evidence/reference-signed.worker.json\",\"bytes\":3398865,\"crc32\":2346481652,\"zip_mode\":33188},{\"path\":\"hia-common-cold.cold/qualification.evidence/reference-tail.worker.json\",\"bytes\":17172,\"crc32\":3680637798,\"zip_mode\":33188}]")
PROCESSES = json.loads("[{\"family\":\"names\",\"label\":\"original\",\"started\":449760773650,\"completed\":470467751882,\"wall\":20706979454,\"archive_completed\":472228870618,\"rc\":0,\"report_sha256\":\"86346624d0f508f8252e3b2adca68ea81603ab87cd3400dec9d9c771ee4e02d4\"},{\"family\":\"names\",\"label\":\"modified\",\"started\":449761269456,\"completed\":470501207113,\"wall\":20739938128,\"archive_completed\":473878269846,\"rc\":0,\"report_sha256\":\"b25535c19da9cd8b4a32b241427ef918347214c18350a0ad84029ea171ae06ab\"},{\"family\":\"exports\",\"label\":\"original\",\"started\":470482698373,\"completed\":473403986786,\"wall\":2921288944,\"archive_completed\":474245802256,\"rc\":0,\"report_sha256\":\"7ad709469c41770867841bcc78d1e79746eb9b9f82ee109faaceb25bccb8dddb\"},{\"family\":\"exports\",\"label\":\"modified\",\"started\":470608467275,\"completed\":473550596318,\"wall\":2942129594,\"archive_completed\":474650229650,\"rc\":0,\"report_sha256\":\"600d3d32228e669d8733ab576fc57caeab2bbe0e7e9ecb8d328ace1e53c3aeb6\"},{\"family\":\"chain\",\"label\":\"original\",\"started\":473411266848,\"completed\":489358147277,\"wall\":15946881451,\"archive_completed\":491392193590,\"rc\":0,\"report_sha256\":\"267dbb6adb5edd14568fb5d087cfa79f1fcbb8469ddf973ce496315625ac09d5\"},{\"family\":\"chain\",\"label\":\"modified\",\"started\":473886478499,\"completed\":489875785038,\"wall\":15989306909,\"archive_completed\":493355329388,\"rc\":0,\"report_sha256\":\"5f000f7032f03d3916dca42a427bbdec8ba4325eca5f1a9f8958093ddb5d109c\"},{\"family\":\"signed\",\"label\":\"original\",\"started\":489430846106,\"completed\":507181587354,\"wall\":17750742491,\"archive_completed\":509473585562,\"rc\":0,\"report_sha256\":\"1bd3b183c11d00859b52771aa4b99e25c19deed50e10c61c26434f5dda84a410\"},{\"family\":\"signed\",\"label\":\"modified\",\"started\":489950902382,\"completed\":508413551414,\"wall\":18462649483,\"archive_completed\":511794580980,\"rc\":0,\"report_sha256\":\"60a5e46f20fe779187832a57da6bfe9effe25aa7c95013b538fd8c4d8747a3bc\"},{\"family\":\"scalar-casts\",\"label\":\"original\",\"started\":507200567378,\"completed\":522296458064,\"wall\":15095891628,\"archive_completed\":524687103995,\"rc\":0,\"report_sha256\":\"13d3342643cf36da625862cd13ebecf64320151fbdeedd2c0a3cec9cb46dc593\"},{\"family\":\"scalar-casts\",\"label\":\"modified\",\"started\":508431887472,\"completed\":523684494199,\"wall\":15252607147,\"archive_completed\":526808591878,\"rc\":0,\"report_sha256\":\"acb3df8fc3cacb2c280370419ce92a24be750c7fbf7fe7e70efd609054b3e96f\"},{\"family\":\"cli\",\"label\":\"original\",\"started\":522316872302,\"completed\":535950232996,\"wall\":13633362377,\"archive_completed\":536281882117,\"rc\":0,\"report_sha256\":\"fd8d2195d1c0982c5cad34c203a47144e56d51e0d172878cf5281a8d630d504e\"},{\"family\":\"cli\",\"label\":\"modified\",\"started\":523706043592,\"completed\":532749510729,\"wall\":9043468390,\"archive_completed\":532970125141,\"rc\":0,\"report_sha256\":\"d5525a6b1de4c1f0bb519c3d0480fb63a9671004d6947dfccc0bbc66e2f29e80\"},{\"family\":\"owned\",\"label\":\"original\",\"started\":532756364455,\"completed\":540443478605,\"wall\":7687115512,\"archive_completed\":541349577986,\"rc\":0,\"report_sha256\":\"2201bea231c8594959c9b4503aaaf0884f7615b2c8383226dfcc82b653dcf968\"},{\"family\":\"owned\",\"label\":\"modified\",\"started\":535957110992,\"completed\":543740830608,\"wall\":7783720919,\"archive_completed\":544529356728,\"rc\":0,\"report_sha256\":\"a2bfee6f083961d582699c03d0aa9d42dbe2767b6d339acd309d43a83a8adcfd\"},{\"family\":\"capacity\",\"label\":\"original\",\"started\":540452570687,\"completed\":548891530849,\"wall\":8438961334,\"archive_completed\":549022805491,\"rc\":0,\"report_sha256\":\"551acb0ad052df95b8002a385ace8a1aaadbe0f2e5519a3addc49f3611c6ce5d\"},{\"family\":\"capacity\",\"label\":\"modified\",\"started\":543750224986,\"completed\":552280906199,\"wall\":8530682416,\"archive_completed\":552413207144,\"rc\":0,\"report_sha256\":\"4dc0b64e4d18ba955bf9f8218f13f270de170627cd60ef894d7f0c1601411bec\"},{\"family\":\"cfg\",\"label\":\"original\",\"started\":548901816339,\"completed\":550681782923,\"wall\":1779967636,\"archive_completed\":550868521948,\"rc\":0,\"report_sha256\":\"5fa8d053a14fca5f91e092787a7f364f841df954f6fb65d6fb2ad0bc6b088a4e\"},{\"family\":\"cfg\",\"label\":\"modified\",\"started\":550700749371,\"completed\":552479379186,\"wall\":1778631108,\"archive_completed\":552669188947,\"rc\":0,\"report_sha256\":\"b77773c4e825db4daf3dc4d30be74df438ba8277c222937af2fe2df2d06bc513\"},{\"family\":\"elf\",\"label\":\"original\",\"started\":552290268500,\"completed\":555596542136,\"wall\":3306274608,\"archive_completed\":555749784246,\"rc\":0,\"report_sha256\":\"e1c6afe858bb9a9a1c3aa09df8d094238090527f76a2933be212099b70187a14\"},{\"family\":\"elf\",\"label\":\"modified\",\"started\":552487314170,\"completed\":555706345587,\"wall\":3219031818,\"archive_completed\":555901431373,\"rc\":0,\"report_sha256\":\"786cf3276efbd3129b5365da9a3b80433a751ac059ae5447cd567d3c7e3bc157\"},{\"family\":\"bulk\",\"label\":\"original\",\"started\":555606965921,\"completed\":557326185992,\"wall\":1719221494,\"archive_completed\":558101501709,\"rc\":0,\"report_sha256\":\"73bbc6cd5067fcda1c06aa9dcc8d2980e1f0ab78a735316b6849ec1f60b81185\"},{\"family\":\"bulk\",\"label\":\"modified\",\"started\":555712105891,\"completed\":557468078031,\"wall\":1755972520,\"archive_completed\":558848245803,\"rc\":0,\"report_sha256\":\"c67b628ade35a2661157763500813a3630f6c7fe61e54500d4b0e4a1395f0dbc\"},{\"family\":\"loan\",\"label\":\"original\",\"started\":557335345881,\"completed\":558818929097,\"wall\":1483583807,\"archive_completed\":559686812410,\"rc\":0,\"report_sha256\":\"07e69bdb4fa4b90758d3cd1a4c8748cd40ebd0e3e59c5cafcbe7ebb9034510da\"},{\"family\":\"loan\",\"label\":\"modified\",\"started\":557475200677,\"completed\":558792450060,\"wall\":1317249744,\"archive_completed\":559313036950,\"rc\":0,\"report_sha256\":\"c1bf30e168d316bc4600358ece9912a5001c110222ca7e1417bb20e3dce12861\"},{\"family\":\"resource\",\"label\":\"original\",\"started\":558799853797,\"completed\":559540613745,\"wall\":740760318,\"archive_completed\":560030959584,\"rc\":0,\"report_sha256\":\"c317cb225dc03fcba74d4852d55796c867029e7a3bb9623ce8a7dc48a86f334e\"},{\"family\":\"resource\",\"label\":\"modified\",\"started\":558859872031,\"completed\":559508764597,\"wall\":648892947,\"archive_completed\":559855854085,\"rc\":0,\"report_sha256\":\"d0a867d2cc8cfc3102b81e845c8751f67cf10cbe90c76fc04481c9beccd90062\"},{\"family\":\"tail\",\"label\":\"original\",\"started\":559514614511,\"completed\":560111668584,\"wall\":597054925,\"archive_completed\":560244302583,\"rc\":0,\"report_sha256\":\"3eb260a2ba60db11ea8d24be632e4634b795fd251bb0a1a7c7dbe1312c840dba\"},{\"family\":\"tail\",\"label\":\"modified\",\"started\":559696221338,\"completed\":560386192496,\"wall\":689973012,\"archive_completed\":560533387604,\"rc\":0,\"report_sha256\":\"e3e02ddfce828f27da888c558c87ac4fe8d68df0e7f0478ba7ecc4531237f7af\"},{\"family\":\"select\",\"label\":\"original\",\"started\":560124662573,\"completed\":561356481720,\"wall\":1231820249,\"archive_completed\":561918487376,\"rc\":0,\"report_sha256\":\"23ea1e1279efff61607107ca2c3ebf61d2691b3bf7f5101f92fcb375115999f2\"},{\"family\":\"select\",\"label\":\"modified\",\"started\":560396938319,\"completed\":561694097938,\"wall\":1297160220,\"archive_completed\":562513188622,\"rc\":0,\"report_sha256\":\"d524175001d26d57717fe600479e26463bcdc3723c173787eca2860f002254ac\"},{\"family\":\"effects\",\"label\":\"original\",\"started\":561366562834,\"completed\":563547402590,\"wall\":2180841169,\"archive_completed\":564231358449,\"rc\":0,\"report_sha256\":\"5e81cba39abca4ab45c455e66b8a1d6874bdbb03a44be14b8c6e5353a541dfa9\"},{\"family\":\"effects\",\"label\":\"modified\",\"started\":561703000313,\"completed\":564045425166,\"wall\":2342425334,\"archive_completed\":564949860501,\"rc\":0,\"report_sha256\":\"76208906faea9c4925ebbf7599e9d50dcf57e94e9db9f54081fad5513e246079\"},{\"family\":\"multi\",\"label\":\"original\",\"started\":563559187918,\"completed\":572099774148,\"wall\":8540587593,\"archive_completed\":573536562069,\"rc\":0,\"report_sha256\":\"190f115f6a5ff9efc5d6a0d0c18403eb4df94c7f1f673a447ba8da2042bf9614\"},{\"family\":\"multi\",\"label\":\"modified\",\"started\":564061264159,\"completed\":572691194361,\"wall\":8629930552,\"archive_completed\":574833261348,\"rc\":0,\"report_sha256\":\"ca0f840945e7bd996e02e4dd940040246df9b143f12c326afd881b7aa013440d\"},{\"family\":\"keyword\",\"label\":\"original\",\"started\":572116662698,\"completed\":574060929022,\"wall\":1944266694,\"archive_completed\":574959804925,\"rc\":0,\"report_sha256\":\"0ef0430b47002058cde0c8a6de8c7e10d1f502631d648020a6084e3ba4fb9d7d\"},{\"family\":\"keyword\",\"label\":\"modified\",\"started\":572705136646,\"completed\":574744946007,\"wall\":2039810113,\"archive_completed\":null,\"rc\":0,\"report_sha256\":\"443f0cf596918163a8a5c65a0f7fc1b4a05f671a6d4e99f8571e240a33619305\"}]")
START = time.monotonic()
DEADLINE = START + LIMIT_SECONDS
DATA_TOKEN = os.environ.pop("HIA_DATA_TOKEN", "")
OUTPUT = Path(os.environ["RUNNER_TEMP"]) / "runtime70ff-original-phase-cost-readback-v2"
OUTPUT.mkdir(mode=0o700, exist_ok=False)
SOURCE = Path(__file__).read_bytes()

def require(ok, message):
    if not ok:
        raise ValueError(message)

def pin(raw):
    return {"bytes": len(raw), "sha256": sha256(raw).hexdigest(),
            "git_blob": sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()}

def wire(value):
    return (json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + "\n").encode()

def pairs(items):
    value = {}
    for key, item in items:
        require(key not in value, "duplicate JSON key")
        value[key] = item
    return value

def document(raw):
    return json.loads(raw, object_pairs_hook=pairs,
                      parse_constant=lambda _: (_ for _ in ()).throw(ValueError("nonfinite JSON")))

def remaining():
    left = DEADLINE - time.monotonic()
    if left <= 0:
        raise TimeoutError("original data readback wall limit")
    return min(45.0, left)

class ArtifactRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, request, fp, code, msg, headers, newurl):
        target = urllib.parse.urlsplit(newurl)
        require(target.scheme == "https" and not target.username and not target.password,
                "artifact redirect domain form")
        selected = super().redirect_request(request, fp, code, msg, headers, newurl)
        if selected is not None:
            selected.remove_header("Authorization")
            selected.unredirected_hdrs.pop("Authorization", None)
        return selected

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, request, fp, code, msg, headers, newurl):
        raise ValueError("Git data API redirect refused")

def download():
    request = urllib.request.Request(
        "https://api.github.com/repos/" + REPOSITORY + "/actions/artifacts/" + str(ARTIFACT["id"]) + "/zip",
        headers={"User-Agent": "Hepta-fixed-original-data-reader",
                 "Accept": "application/vnd.github+json",
                 "X-GitHub-Api-Version": "2022-11-28",
                 "Authorization": "Bearer " + DATA_TOKEN})
    try:
        with urllib.request.build_opener(ArtifactRedirect()).open(request, timeout=remaining()) as response:
            raw = response.read(ARTIFACT["bytes"] + 1)
    except Exception:
        raise ValueError("fixed original artifact download failed") from None
    finally:
        request.remove_header("Authorization")
    require(pin(raw) == {k: ARTIFACT[k] for k in ("bytes", "sha256", "git_blob")},
            "whole original ZIP identity differs")
    return raw

PUBLISH_NAMES = frozenset({"ORIGINALS.json", "TIMING_PROJECTION.json",
                          "ORIGINAL_PHASE_REPORTS.zip", "ORIGINAL_PHASE_REPORTS.zip.json"})

def publish(name, raw):
    require(name in PUBLISH_NAMES and isinstance(raw, bytes) and len(raw) <= 64 << 20,
            "fixed Git data publication domain")
    expected = pin(raw)
    opener = urllib.request.build_opener(NoRedirect())
    headers = {"User-Agent": "Hepta-fixed-original-data-transport",
               "Accept": "application/vnd.github+json",
               "X-GitHub-Api-Version": "2022-11-28",
               "Authorization": "Bearer " + DATA_TOKEN}
    request = urllib.request.Request(
        "https://api.github.com/repos/" + REPOSITORY + "/git/blobs",
        data=json.dumps({"content": base64.b64encode(raw).decode("ascii"), "encoding": "base64"}).encode(),
        headers={**headers, "Content-Type": "application/json"}, method="POST")
    read_request = None
    try:
        with opener.open(request, timeout=remaining()) as response:
            reply = response.read(65537)
        require(len(reply) <= 65536 and document(reply).get("sha") == expected["git_blob"],
                "Git blob publication identity differs")
        read_request = urllib.request.Request(
            "https://api.github.com/repos/" + REPOSITORY + "/git/blobs/" + expected["git_blob"],
            headers=headers)
        bound = len(raw) * 2 + (1 << 20)
        with opener.open(read_request, timeout=remaining()) as response:
            reply = response.read(bound + 1)
        require(len(reply) <= bound, "Git blob readback extent")
        value = document(reply)
        require(value.get("sha") == expected["git_blob"] and value.get("size") == len(raw)
                and value.get("encoding") == "base64", "Git blob readback metadata")
        encoded = "".join(value["content"].split())
        actual = base64.b64decode(encoded, validate=True)
        require(base64.b64encode(actual).decode("ascii") == encoded and actual == raw,
                "complete original Git data readback differs")
    except Exception:
        raise ValueError("fixed Git blob publication/readback failed") from None
    finally:
        request.remove_header("Authorization")
        if read_request is not None:
            read_request.remove_header("Authorization")
        headers.clear()
    (OUTPUT / name).write_bytes(raw)
    require((OUTPUT / name).read_bytes() == raw, "local data output readback differs")
    return {"path": name, **expected, "complete_git_readback": True}

def timing_rows(value, path="$"):
    rows = []
    if isinstance(value, dict):
        timed = [key for key in value
                 if any(word in key.lower() for word in ("elapsed", "duration", "monotonic"))
                 or key.lower().endswith(("_seconds", "_ns"))]
        if timed:
            scalars = {key: item for key, item in value.items()
                       if item is None or type(item) in (bool, int, float, str)}
            rows.append({"json_path": path, "timing_keys": timed, "scalar_fields": scalars})
        for key, item in value.items():
            rows.extend(timing_rows(item, path + "/" + key.replace("~", "~0").replace("/", "~1")))
    elif isinstance(value, list):
        for index, item in enumerate(value):
            rows.extend(timing_rows(item, path + "/" + str(index)))
    return rows

report = {"schema": "hepta.audit.runtime70ff.original-phase-cost-readback.v2",
          "status": "HOLD", "original_run": ORIGINAL_RUN, "original_job": ORIGINAL_JOB,
          "runtime_source": "70ff5927b1605cef632ea5c15c2bd6847a2d4886",
          "hepta_source": "dafd797f12c3175241d5977166a243db51b2cea7",
          "product_execution": False, "native_execution": False,
          "original_cold_reexecuted": False, "original_qualification_transferred": False,
          "original_failure_changed": False, "publication": [], "wall_limit_seconds": LIMIT_SECONDS}
try:
    require(DATA_TOKEN and pin(SOURCE)["sha256"] == os.environ["OBSERVER_SHA256"],
            "observer/source access binding")
    original = download()
    report["archive"] = pin(original)
    sources, projections = [], []
    bundle = io.BytesIO()
    with zipfile.ZipFile(io.BytesIO(original)) as archive, zipfile.ZipFile(bundle, "w") as retained:
        infos = archive.infolist()
        require(len(infos) == ARTIFACT["members"] and len({x.filename for x in infos}) == len(infos),
                "whole ZIP member inventory differs")
        available = {x.filename: x for x in infos}
        for expected in SELECTED:
            remaining()
            info = available.get(expected["path"])
            require(info is not None and not info.is_dir() and not info.flag_bits & 1
                    and info.file_size == expected["bytes"] and info.CRC == expected["crc32"]
                    and info.external_attr >> 16 == expected["zip_mode"],
                    "fixed selected original metadata differs")
            name = PurePosixPath(info.filename)
            require(not name.is_absolute() and ".." not in name.parts and str(name) == info.filename
                    and "\\" not in info.filename and "\0" not in info.filename, "original member path")
            with archive.open(info) as stream:
                raw = stream.read(info.file_size + 1)
                require(len(raw) == info.file_size and stream.read(1) == b"", "original member extent")
            row = {"path": info.filename, **pin(raw), "crc32": info.CRC,
                   "zip_mode": info.external_attr >> 16, "zip_time": list(info.date_time)}
            value = document(raw)
            require(isinstance(value, dict), "original report object")
            checks = value.get("checks")
            projection = {"source": row, "root_keys": sorted(value), "timing_rows": timing_rows(value),
                          "top_level_scalar_fields": {k: v for k, v in value.items()
                              if v is None or type(v) in (bool, int, float, str)}}
            if isinstance(checks, dict):
                projection["checks"] = checks
            projections.append(projection)
            sources.append(row)
            zi = zipfile.ZipInfo(info.filename, date_time=info.date_time)
            zi.external_attr = info.external_attr
            zi.compress_type = zipfile.ZIP_DEFLATED
            retained.writestr(zi, raw, compress_type=zipfile.ZIP_DEFLATED, compresslevel=1)
    require(len(sources) == 53, "complete fixed 36 phase plus 17 reference report inventory")
    retained_raw = bundle.getvalue()
    with zipfile.ZipFile(io.BytesIO(retained_raw)) as rebuilt:
        require(len(rebuilt.infolist()) == 53 and rebuilt.testzip() is None, "retained report archive CRC")
        for row in sources:
            require(pin(rebuilt.read(row["path"])) == {k: row[k] for k in ("bytes", "sha256", "git_blob")},
                    "retained original report full-byte identity")
    originals = {"schema": "hepta.audit.original-phase-reports.v1",
                 "archive": report["archive"], "original_run": ORIGINAL_RUN, "original_job": ORIGINAL_JOB,
                 "members": sources, "retained_archive": pin(retained_raw)}
    projection = {"schema": "hepta.audit.original-phase-timing-projection.v1",
                  "archive": report["archive"], "original_run": ORIGINAL_RUN, "original_job": ORIGINAL_JOB,
                  "phase_processes": PROCESSES, "reports": projections,
                  "interpretation": "Scalar timing fields only; durations may be nested and must not be summed blindly.",
                  "product_execution": False}
    wrapper = {"schema": "hepta.audit.original-report-archive-transport.v1",
               "archive": pin(retained_raw), "data_base64": base64.b64encode(retained_raw).decode("ascii"),
               "original_archive": report["archive"], "members": len(sources)}
    for name, raw in (("ORIGINALS.json", wire(originals)), ("TIMING_PROJECTION.json", wire(projection)),
                      ("ORIGINAL_PHASE_REPORTS.zip", retained_raw),
                      ("ORIGINAL_PHASE_REPORTS.zip.json", wire(wrapper))):
        report["publication"].append(publish(name, raw))
    require(Path(__file__).read_bytes() == SOURCE, "observer changed")
    report.update(status="READBACK_PASS", observer=pin(SOURCE), selected_count=len(sources),
                  selected_bytes=sum(row["bytes"] for row in sources),
                  projection_timing_rows=sum(len(row["timing_rows"]) for row in projections))
except Exception as error:
    report["error"] = {"type": type(error).__name__, "message": str(error)}
finally:
    DATA_TOKEN = ""
    report["wall_seconds"] = time.monotonic() - START
    raw = wire(report)
    (OUTPUT / "RESULT.json").write_bytes(raw)
    (OUTPUT / "observe_original_phase_costs.py").write_bytes(SOURCE)
    print("HIA_ORIGINAL_PHASE_COST_RESULT " + json.dumps(
        {"result": report, "pin": pin(raw)}, sort_keys=True, separators=(",", ":")), flush=True)
if report["status"] != "READBACK_PASS":
    raise SystemExit(1)
