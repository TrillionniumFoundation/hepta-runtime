"""Small independent synthetic format controls; no native execution or original gate."""
from __future__ import annotations

import ast
from contextlib import contextmanager
import hashlib
import io
import json
import os
from pathlib import Path
import stat
import struct
import tempfile
import unittest
from unittest import mock

import hia_cold_journal_diagnostic as d
import original_journal_reader as original

ROOT = Path(__file__).resolve().parent
MAGIC = lambda value: int.from_bytes(value, "little")
START = (1 << 60) + 12345
OUTER = START + 1000 * 1_000_000_000
DRIVER = 1234
IMAGE = b"\x7fELF" + bytes(range(172))
INPUT = b"all original input bytes\0\xff"
ARGV = (b"tool", b"--case", b"\xffraw")


def qwords(values):
    return struct.pack("<" + str(len(values)) + "Q", *values)


def payload(argv=ARGV):
    return qwords((len(argv),)) + b"".join(qwords((len(value),)) + value for value in argv)


def encoded_strings(values):
    return b"".join(qwords((len(value),)) + value + b"\0" for value in values)


def request(args, *, driver=DRIVER, start=START, outer=OUTER, argv=ARGV):
    mode, seconds = args[4], args[2]
    passed = ([100 + args[3]] if args[3] else []) + [100 + x for x in args[5:]]
    if mode == 0:
        h = (MAGIC(b"HIASUB01"), driver, min(outer, start + seconds * 10**9),
             100 + args[0], 100 + args[1], 200, 201, 202, 203,
             len(argv), 4, 16*d.MIB, 16*d.MIB, 3*10**9, 0, 0)
        tail = (b"HIAPFD01" + qwords((len(passed),)) + qwords(passed)) if passed else b""
    else:
        h = (MAGIC(b"HIACOW01"), driver, start, start + seconds * 10**9, seconds,
             100 + args[0], 100 + args[1], 200, 201, 203, 202,
             len(argv), 4, len(passed), 0, 0)
        tail = qwords(passed)
    return qwords(h) + encoded_strings((*argv, *d.ENVIRONMENT)) + tail


def run_result(args, *, stdout=b"complete stdout\0\xff", stderr=b"", shared=b"",
               exit_code=0, elapsed=987654321, driver=DRIVER, start=START,
               outer=OUTER, receipt_override=None, request_override=None):
    req = request(args, driver=driver, start=start, outer=outer) if request_override is None else request_override
    if args[4] == 0:
        r = [MAGIC(b"HIASBR01"), exit_code & d.U64, 0, (exit_code << 8) if exit_code >= 0 else -exit_code,
             5678, len(stdout), len(stdout), len(stderr), len(stderr), 0, 0, 0, 1, 1, elapsed, 1]
        receipt = qwords(r)
    else:
        identities = [(5678, (1 << 54) + 11, 5678, 2345, 2345, 3)]
        events = [(1, start + 10, 5678, 0, 0),
                  (5, start + 1200, 5678, (1 << 54) + 11, exit_code & d.U64)]
        r = [MAGIC(b"HIACOR01"), int(exit_code != 0), 2345, driver, start,
             start + args[2] * 10**9, args[2], 3*10**9, 5678, exit_code & d.U64,
             0, 1, 1, 1, 0, 0, len(events), 0, len(identities),
             start + 1234, start + 1234 + 3*10**9, 0, 1, start + 3000,
             0, 4096, 16384, 65536, 1, 0, 0, 0]
        receipt = qwords(r) + b"".join(qwords(x) for x in (*identities, *events))
    if receipt_override is not None:
        receipt = receipt_override
    h = (MAGIC(b"HIAQRR01"), len(stdout), len(stderr), len(receipt),
         len(shared), args[4], len(req), 0)
    return qwords(h) + receipt + stdout + stderr + shared + req


class Fixture:
    def __init__(self):
        self.rows = []

    def add(self, op, ident, args=(), body=b"", result=b"", failure=0):
        self.rows.append((op, ident, tuple(args), body, result, failure))
        return self

    def base(self):
        return self.add(1, 1, body=b"image", result=IMAGE).add(1, 2, body=b"stdin", result=INPUT)

    def run(self, *, ident=3, args=(1, 2, 20, 0, 0), **kw):
        return self.add(5, ident, args, payload(), run_result(args, **kw))

    @property
    def plan(self):
        return b"HIAQPL01" + qwords((len(self.rows), 0, 0)) + b"".join(
            qwords((op, ident, len(args), len(body))) + qwords(args) + body
            for op, ident, args, body, result, failure in self.rows)

    @property
    def logical(self):
        return b"".join(b"HIAQJL01" + qwords((i, op, ident, len(args), len(body), len(result), failure))
                        + qwords(args) + body + result
                        for i, (op, ident, args, body, result, failure) in enumerate(self.rows))

    def parse(self, *, raw=None, logical=None, split=65504, mode=0, **kw):
        if raw is None:
            raw = encode(self.logical if logical is None else logical, split=split, mode=mode)
        return d.journal_progress(raw, self.plan, kw.pop("driver", DRIVER), kw.pop("outer", OUTER),
                                  expected_plan_sha256=d.sha(self.plan), expected_nodes=len(self.rows),
                                  expected_physical_sha256=d.sha(raw), **kw)


def frame(raw, mode=0):
    if mode == 0:
        body = raw
    elif mode == 1:
        body = qwords((len(raw) << 1,)) + raw
    elif mode == 2:
        body = struct.pack("<BH", 0, len(raw)) + raw
    else:
        raise ValueError(mode)
    return b"HIAQAZ02" + qwords((len(raw), len(body), mode)) + body


def encode(raw, *, split=65504, mode=0):
    return b"".join(frame(raw[at:at+split], mode) for at in range(0, len(raw), split))


def backref(size, prior):
    return b"HIAQAZ03" + qwords((size, 8, 3, prior))


class OriginalFormatControls(unittest.TestCase):
    def test_decoder_is_full_original_source_not_a_reimplemented_codec(self):
        raw = (ROOT / "original_journal_reader.py").read_bytes()
        self.assertEqual(d.sha(raw), d.ORIGINAL_READER_SHA256)
        old_ast, new_ast = ast.parse(raw), ast.parse((ROOT / "hia_cold_journal_diagnostic.py").read_bytes())
        old = next(n for n in old_ast.body if isinstance(n, ast.FunctionDef) and n.name == "decode")
        new = next(n for n in new_ast.body if isinstance(n, ast.FunctionDef) and n.name == "decode")
        self.assertEqual(ast.dump(old, include_attributes=False), ast.dump(new, include_attributes=False))
        self.assertEqual(ast.get_source_segment(raw.decode(), old),
                         ast.get_source_segment((ROOT / "hia_cold_journal_diagnostic.py").read_text(), new))

    def test_original_mode0_20s_complete_result_matches_original_reader(self):
        f = Fixture().base().run()
        raw = encode(f.logical, split=101, mode=2)
        old = original.journal_progress(raw, f.plan, DRIVER, OUTER)
        new = f.parse(raw=raw)
        for key in ("encoded_sha256", "logical_sha256", "complete_records",
                    "started_records", "all_plan_records_complete"):
            self.assertEqual(old[key], new[key])
        self.assertEqual(str(old["encoded_bytes"]), new["encoded_bytes"])
        self.assertEqual(new["run_custody"][0]["receipt"]["header_u64"],
                         [str(x) for x in old["run_custody"][0]["receipt"]])
        self.assertFalse(new["scope"]["whole_cold_qualified"])
        self.assertFalse(new["driver_completion"]["observed"])

    def test_all_original_modes_and_budgets_with_boundary_spanning_frames(self):
        for mode in (0, 1):
            for seconds in (15, 20, 180):
                for split in (1, 7, 63, 64, 127, 65504):
                    with self.subTest(mode=mode, seconds=seconds, split=split):
                        f = Fixture().base().run(args=(1, 2, seconds, 0, mode))
                        r = f.parse(split=split)
                        self.assertTrue(r["all_plan_records_and_physical_frames_complete"])
                        self.assertEqual(r["run_custody"][0]["mode_u64"], str(mode))
                        self.assertEqual(r["run_custody"][0]["budget_seconds_u64"], str(seconds))

    def test_every_raw_u64_and_high_timestamps_preserve_decimal_strings(self):
        f = Fixture().base().run(args=(1, 2, 180, 0, 1), exit_code=-9)
        r = f.parse()
        run = r["run_custody"][0]
        self.assertEqual(run["receipt"]["header_u64"][9], "18446744073709551607")
        self.assertEqual(run["receipt"]["leader_exit_code_signed"], "-9")
        self.assertEqual(run["receipt"]["fields_u64"]["request_start_ns"], str(START))
        self.assertEqual(run["request"]["header_u64"][2], str(START))
        self.assertEqual(run["receipt"]["event_rows_u64"][-1][-1], "18446744073709551607")
        self.assertEqual(run["receipt"]["identity_rows_u64"][0][1], str((1 << 54)+11))
        for row in r["records"]:
            self.assertTrue(all(type(v) is str for v in row["header_u64"] + row["arguments_u64"]))
        self.assertTrue(all(type(v) is str for v in run["receipt"]["header_u64"]))
        self.assertEqual(json.loads(d.encoded(r)), r)

    def test_mode0_does_not_infer_start_from_a_clamped_deadline(self):
        outer = START + 1_000_000_000
        f = Fixture().base().run(outer=outer, elapsed=(1 << 54) + 7)
        run = f.parse(outer=outer)["run_custody"][0]
        self.assertIsNone(run["request"]["absolute_request_start_ns"])
        self.assertFalse(run["request"]["start_inferred_from_deadline"])
        self.assertEqual(run["request"]["absolute_deadline_ns"], str(outer))
        self.assertEqual(run["receipt"]["reported_child_elapsed"]["ns"], str((1 << 54)+7))
        self.assertFalse(run["receipt"]["cpu_time_claimed"])

    def test_mode1_keeps_its_actual_nonclamped_absolute_request(self):
        outer = START + 1_000_000_000
        f = Fixture().base().run(args=(1, 2, 20, 0, 1), outer=outer)
        run = f.parse(outer=outer)["run_custody"][0]
        self.assertGreater(int(run["request"]["absolute_deadline_ns"]), outer)
        self.assertEqual(run["receipt"]["observed_request_to_cleanup"]["ns"], "1234")
        self.assertEqual(run["receipt"]["observed_cleanup_to_report"]["ns"], "1766")

    def test_full_image_stdin_and_output_part_hashes_are_bound(self):
        f = Fixture().base().run(stdout=b"complete output" * 10000, stderr=b"stderr\0")
        run = f.parse()["run_custody"][0]
        self.assertEqual(run["inputs"][0]["current_sha256"], d.sha(IMAGE))
        self.assertEqual(run["inputs"][1]["current_sha256"], d.sha(INPUT))
        self.assertEqual(run["parts"]["stdout"]["sha256"], d.sha(b"complete output"*10000))
        self.assertEqual(run["parts"]["stderr"]["sha256"], d.sha(b"stderr\0"))
        self.assertTrue(run["input_comparison_eligible"])

    def test_comparison_key_excludes_pids_deadlines_but_keeps_actual_inputs(self):
        first = Fixture().base().run().parse()["run_custody"][0]
        second_fixture = Fixture().base().run(driver=1235, start=START+11, outer=OUTER+11)
        second = second_fixture.parse(driver=1235, outer=OUTER+11)["run_custody"][0]
        self.assertEqual(first["input_comparison_key_sha256"], second["input_comparison_key_sha256"])
        third = Fixture().add(1,1,body=b"image",result=IMAGE+b"x").add(1,2,body=b"stdin",result=INPUT).run()
        self.assertNotEqual(first["input_comparison_key_sha256"],
                            third.parse()["run_custody"][0]["input_comparison_key_sha256"])

    def test_same_plan_fields_but_changed_actual_argument_or_payload_are_rejected(self):
        f = Fixture().base().run()
        run_offset = len(Fixture().base().logical)
        for offset in (64, run_offset+64, run_offset+64+5*8+16):
            bad = bytearray(f.logical); bad[offset] ^= 1
            with self.subTest(offset=offset), self.assertRaises(d.InvalidJournal):
                f.parse(logical=bytes(bad))

    def test_wrong_plan_fullsha_count_reserved_words_or_trailing_bytes_refuse(self):
        f = Fixture().base()
        for raw, sha, count in ((f.plan, "0"*64, 2), (f.plan, d.sha(f.plan), 3),
                                (f.plan[:16]+qwords((1,))+f.plan[24:],
                                 d.sha(f.plan[:16]+qwords((1,))+f.plan[24:]), 2),
                                (f.plan+b"tail", d.sha(f.plan+b"tail"), 2)):
            with self.subTest(count=count, size=len(raw)), self.assertRaises(d.InvalidJournal):
                d.Plan(raw, sha, count)

    def test_wrong_driver_pid_complete_request_argv_or_environment_refuse(self):
        args = (1,2,20,0,0)
        req = request(args)
        variants = [req[:8]+qwords((DRIVER+1,))+req[16:],
                    req.replace(b"--case", b"--cast"),
                    req.replace(b"LANG=C.UTF-8", b"LANG=D.UTF-8")]
        for bad in variants:
            f = Fixture().base().run(request_override=bad)
            with self.subTest(hash=d.sha(bad)), self.assertRaises(d.InvalidJournal):
                f.parse()

    def test_mode_budget_and_complete_receipt_partitions_cannot_be_redeclared(self):
        for mode, seconds in ((2,20),(0,21),(1,0)):
            f = Fixture().base().run(args=(1,2,seconds,0,mode))
            with self.subTest(mode=mode,seconds=seconds), self.assertRaises(d.InvalidJournal):
                f.parse()
        f = Fixture().base().run()
        row = list(f.rows[-1]); bad = bytearray(row[4]); bad[24:32] = qwords((127,)); row[4] = bytes(bad)
        f.rows[-1] = tuple(row)
        with self.assertRaises(d.InvalidJournal):
            f.parse()

    def test_zero_failure_cannot_hide_invalid_owner_custody(self):
        for mode in (0,1):
            args=(1,2,20,0,mode)
            result=run_result(args)
            bad=bytearray(result)
            word=12 if mode==0 else 13
            bad[64+word*8:64+(word+1)*8]=qwords((0,))
            f=Fixture().base().add(5,3,args,payload(),bytes(bad))
            with self.subTest(mode=mode),self.assertRaises(d.InvalidJournal):
                f.parse()

    def test_original_failure_with_short_receipt_is_preserved_not_promoted(self):
        args=(1,2,20,0,0)
        f=Fixture().base().add(5,3,args,payload(),run_result(args,receipt_override=b""),74)
        r=f.parse()
        self.assertEqual(r["diagnostic_status"],"INCOMPLETE_OR_FAILED_ORIGINAL")
        self.assertEqual(r["failed_records"][0]["failure_u64"],"74")
        self.assertFalse(r["run_custody"][0]["decoded"])
        self.assertFalse(r["all_plan_records_and_physical_frames_complete"])

    def test_record_after_original_failure_refuses(self):
        f=Fixture().base().add(2,3,body=b"x",result=b"x",failure=74).add(2,4,body=b"y",result=b"y")
        with self.assertRaises(d.InvalidJournal):
            f.parse()

    def test_physical_partial_header_and_payload_hash_every_available_byte(self):
        f=Fixture().base().run()
        complete=encode(f.logical)
        for raw in (complete+b"HIAQAZ", complete+b"HIAQAZ02"+qwords((100,100,0))+b"partial"):
            r=f.parse(raw=raw)
            self.assertEqual(r["encoded_sha256"],d.sha(raw))
            self.assertEqual(r["encoded_bytes"],str(len(raw)))
            self.assertTrue(r["all_plan_records_complete"])
            self.assertFalse(r["all_plan_records_and_physical_frames_complete"])
            self.assertIsNotNone(r["incomplete_physical_frame"])

    def test_logical_partial_header_prefix_and_result_never_complete(self):
        f=Fixture().base().run()
        for count in (7,64,68,len(f.logical)-1):
            raw=encode(f.logical[:count],split=17)
            r=f.parse(raw=raw)
            self.assertFalse(r["all_plan_records_and_physical_frames_complete"])
            self.assertEqual(r["logical_sha256"],d.sha(f.logical[:count]))
            self.assertEqual(r["encoded_sha256"],d.sha(raw))

    def test_huge_partial_result_length_is_preserved_without_allocating_or_float(self):
        f=Fixture().add(1,1,body=b"image",result=IMAGE)
        partial=b"HIAQJL01"+qwords((0,1,1,0,5,(1<<54)+17,0))+b"image"+b"available"
        r=f.parse(logical=partial)
        self.assertEqual(r["incomplete_record"]["expected_result_bytes"],str((1<<54)+17))
        self.assertEqual(r["incomplete_record"]["captured_result"]["bytes"],"9")

    def test_dedicated_shared_snapshot_updates_actual_live_bytes(self):
        f=Fixture().base().add(2,3,body=b"01234567",result=b"01234567")
        f.add(8,4,(3,),result=b"01234567")
        f.run(ident=5,args=(1,2,20,4,0),shared=b"76543210")
        f.run(ident=6,args=(1,4,15,0,0))
        r=f.parse()
        self.assertEqual(r["run_custody"][0]["inputs"][2]["current_sha256"],d.sha(b"01234567"))
        self.assertEqual(r["run_custody"][1]["inputs"][1]["current_sha256"],d.sha(b"76543210"))

    def test_unsnapshotted_mutable_descriptor_cannot_reuse_old_input_hash(self):
        f=Fixture().base().add(2,3,body=b"01234567",result=b"01234567")
        f.add(16,4,(3,),result=b"01234567")
        f.run(ident=5,args=(1,2,20,0,0,4))
        f.run(ident=6,args=(1,4,20,0,0))
        r=f.parse()
        second=r["run_custody"][1]
        self.assertIsNone(second["inputs"][1]["current_sha256"])
        self.assertFalse(second["input_comparison_eligible"])
        self.assertIsNone(second["input_comparison_key_sha256"])

    def test_drop_reuse_and_use_after_drop_are_exact(self):
        f=Fixture().base().add(11,0,(1,)).add(1,1,body=b"image",result=IMAGE+b"new").run()
        r=f.parse()
        self.assertEqual(r["run_custody"][0]["inputs"][0]["current_sha256"],d.sha(IMAGE+b"new"))
        bad=Fixture().base().add(11,0,(1,)).run()
        with self.assertRaises(d.InvalidJournal):
            bad.parse()
        duplicate=Fixture().base().add(1,1,body=b"another",result=IMAGE)
        with self.assertRaises(d.InvalidJournal):
            duplicate.parse()

    def test_result_part_and_scalar_actual_bytes_are_checked(self):
        out=b"result bytes"
        f=Fixture().base().run(stdout=out)
        f.add(14,4,(3,1),result=out).add(10,5,(4,),result=qwords((len(out),)))
        f.add(13,6,(4,),result=hashlib.sha256(out).digest()).add(9,7,(4,),result=qwords((104,)))
        self.assertTrue(f.parse()["all_plan_records_complete"])
        row=list(f.rows[3]);row[4]=b"x"*len(out);f.rows[3]=tuple(row)
        with self.assertRaises(d.InvalidJournal):
            f.parse()

    def test_valid_az03_backreference_is_original_boundary_and_fullbytes(self):
        f=Fixture().add(2,1,body=b"A"*128,result=b"A"*128)
        raw=frame(f.logical[:64])+frame(b"A"*64)+b"".join(backref(64,96) for _ in range(3))
        new=f.parse(raw=raw)
        old=original.journal_progress(raw,f.plan,DRIVER,OUTER)
        self.assertEqual(new["logical_sha256"],old["logical_sha256"])
        self.assertEqual(new["modes"]["3"],3)
        self.assertTrue(new["all_plan_records_complete"])

    def test_az03_wrong_boundary_size_chain_and_short_physical_target_refuse(self):
        f=Fixture().add(2,1,body=b"A"*128,result=b"A"*128)
        prefix=frame(f.logical[:64])+frame(b"A"*64)
        variants=[
            prefix+backref(64,97),
            prefix+backref(63,96),
            prefix+backref(64,len(prefix)),
            prefix+backref(64,96)+backref(64,len(prefix)),
        ]
        for raw in variants:
            with self.subTest(hash=d.sha(raw)),self.assertRaises(d.InvalidJournal) as raised:
                f.parse(raw=raw)
            self.assertTrue(raised.exception.report["full_physical_hash_complete"])
            self.assertEqual(raised.exception.report["encoded_sha256"],d.sha(raw))
        raw=frame(b"H")+frame(b"IAQJL01"+bytes(25))+backref(1,0)
        with self.assertRaises(d.InvalidJournal):
            f.parse(raw=raw)

    def test_backreference_second_read_is_full_hash_fenced(self):
        f=Fixture().add(2,1,body=b"A"*128,result=b"A"*128)
        raw=frame(f.logical[:64])+frame(b"A"*64)+b"".join(backref(64,96) for _ in range(3))
        class Changed(io.BytesIO):
            def read(self,count=-1):
                position=self.tell()
                value=super().read(count)
                if position==96 and count==96:
                    value=value[:-1]+b"B"
                return value
        with self.assertRaises(d.InvalidJournal) as raised:
            d.parse_stream(Changed(raw),f.plan,expected_plan_sha256=d.sha(f.plan),
                expected_nodes=1,driver_pid=DRIVER,deadline_ns=OUTER)
        self.assertIn("referenced physical frame changed",str(raised.exception))

    def test_original_literal_rle_lz_and_invalid_codecs_preserve_original_results(self):
        raw=b"abcdefgh"*8
        frames=[
            frame(raw,0),frame(raw,1),frame(raw,2),
            b"HIAQAZ01"+qwords((len(raw),16,1))+qwords(((8<<1)|1,))+b"abcdefgh",
            b"HIAQAZ02"+qwords((64,16,2))+struct.pack("<BH",0,8)+b"abcdefgh"+struct.pack("<BHH",1,56,8),
        ]
        for value in frames:
            self.assertEqual(d.decode(value),raw)
            self.assertEqual(d.decode(value),original.decode(value))
        for value in (b"HIAQAZ01"+qwords((1,8,1))+qwords((0,)),
                      b"HIAQAZ02"+qwords((8,5,2))+struct.pack("<BHH",1,8,0)):
            with self.assertRaises(AssertionError):
                d.decode(value)

    def test_driver_completion_requires_full_real_plan_and_journal_hashes(self):
        f=Fixture().base().run()
        raw=encode(f.logical)
        receipt=b"HIAQOK01"+qwords((3,len(f.plan),len(raw)))+hashlib.sha256(raw).digest()
        r=f.parse(raw=raw,driver_receipt=receipt)
        self.assertTrue(r["driver_completion"]["observed"])
        self.assertFalse(r["driver_completion"]["qualified_cold_build"])
        for bad in (receipt[:-1]+bytes((receipt[-1]^1,)),receipt[:8]+qwords((2,))+receipt[16:]):
            with self.subTest(hash=d.sha(bad)),self.assertRaises(d.InvalidJournal):
                f.parse(raw=raw,driver_receipt=bad)
        with self.assertRaises(d.InvalidJournal):
            f.parse(raw=raw+b"tail",driver_receipt=receipt)

    def test_deadline_and_bad_expected_physical_hash_are_not_accepted(self):
        f=Fixture().base()
        raw=encode(f.logical)
        with self.assertRaises(d.InvalidJournal):
            d.parse_stream(io.BytesIO(raw),f.plan,expected_plan_sha256=d.sha(f.plan),
                           expected_nodes=2,driver_pid=DRIVER,deadline_ns=OUTER,
                           observation_deadline=0)
        with self.assertRaises(d.InvalidJournal):
            d.journal_progress(raw,f.plan,DRIVER,OUTER,expected_plan_sha256=d.sha(f.plan),
                               expected_nodes=2,expected_physical_sha256="0"*64)


class ActualFileControls(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name).resolve()
        self.f=Fixture().base().run()
        self.plan=self.root/"plan.hiacases"
        self.journal=self.root/"journal.bin"
        self.plan.write_bytes(self.f.plan)
        self.raw=encode(self.f.logical)
        self.journal.write_bytes(self.raw)

    def parse(self,path=None):
        return d.parse_file(path or self.journal,self.plan,
                            expected_plan_sha256=d.sha(self.f.plan),expected_nodes=3,
                            expected_physical_sha256=d.sha(self.raw),driver_pid=DRIVER,
                            deadline_ns=OUTER)

    def test_complete_owned_fd_and_original_mode_are_observed(self):
        self.journal.chmod(0o400)
        report=self.parse()
        self.assertEqual(report["physical_file"]["mode"],"0o400")
        self.assertEqual(report["encoded_sha256"],d.sha(self.raw))

    def test_symlink_hardlink_and_fifo_are_rejected_without_native_effect(self):
        alias=self.root/"alias"
        alias.symlink_to(self.journal)
        with self.assertRaises(d.InvalidJournal):
            self.parse(alias)
        alias.unlink()
        os.link(self.journal,alias)
        with self.assertRaises(d.InvalidJournal):
            self.parse(alias)
        alias.unlink()
        os.mkfifo(alias)
        with self.assertRaises(d.InvalidJournal):
            self.parse(alias)

    def test_parent_swap_is_rejected_while_original_fd_remains_bound(self):
        sub=self.root/"sub";sub.mkdir()
        path=sub/"owned";path.write_bytes(b"original")
        with self.assertRaises(d.InvalidJournal):
            with d.held_regular(path) as (stream,info):
                self.assertEqual(stream.read(),b"original")
                sub.rename(self.root/"retired")
                sub.mkdir()
                (sub/"owned").write_bytes(b"alternate")

    def test_same_bytes_changed_during_read_still_refuse_original_fd_stamp(self):
        with self.assertRaises(d.InvalidJournal):
            with d.held_regular(self.journal) as (stream,info):
                self.assertEqual(stream.read(),self.raw)
                os.utime(self.journal,ns=(info.st_atime_ns,info.st_mtime_ns+1000000))

    def test_final_deadline_after_source_fence_is_checked(self):
        state={"held":0,"now":0.0}
        original=d.held_regular
        @contextmanager
        def held(path):
            state["held"]+=1
            try:
                with original(path) as value:
                    yield value
            finally:
                state["held"]-=1
                if state["held"]==0:
                    state["now"]=1.001
        with mock.patch.object(d,"held_regular",held), mock.patch.object(
                d.time,"monotonic",side_effect=lambda:state["now"]):
            with self.assertRaisesRegex(d.InvalidJournal,"diagnostic observation deadline elapsed"):
                d.parse_file(self.journal,self.plan,expected_plan_sha256=d.sha(self.f.plan),
                    expected_nodes=3,expected_physical_sha256=d.sha(self.raw),driver_pid=DRIVER,
                    deadline_ns=OUTER,observation_deadline=1.0)
        self.assertEqual(state["held"],0)

    def test_inflight_parent_symlink_is_refused_and_all_directory_fds_close(self):
        import errno
        sub=self.root/"race-parent";sub.mkdir()
        path=sub/"owned";path.write_bytes(b"original input")
        retired=self.root/"retired-race-parent"
        opened,seen={},[]
        actual_open,actual_close=os.open,os.close
        def close(descriptor):
            opened.pop(descriptor,None)
            return actual_close(descriptor)
        def swapped(name,flags,*args,**kwargs):
            if str(name)==sub.name and kwargs.get("dir_fd") is not None and not seen:
                seen.append(True)
                sub.rename(retired)
                sub.symlink_to(retired,target_is_directory=True)
                try:
                    self.assertTrue(sub.is_symlink())
                    descriptor=actual_open(name,flags,*args,**kwargs)
                    opened[descriptor]=str(name)
                    return descriptor
                finally:
                    sub.unlink()
                    retired.rename(sub)
            descriptor=actual_open(name,flags,*args,**kwargs)
            opened[descriptor]=str(name)
            return descriptor
        with mock.patch.object(d.os,"open",side_effect=swapped),mock.patch.object(
                d.os,"close",side_effect=close):
            with self.assertRaises((d.InvalidJournal,OSError)) as caught:
                with d.held_regular(path) as (stream,info):
                    stream.read()
        if isinstance(caught.exception,OSError):
            self.assertIn(caught.exception.errno,(errno.ELOOP,errno.ENOTDIR))
        self.assertEqual(seen,[True])
        self.assertEqual(opened,{})
        self.assertFalse(sub.is_symlink())
        self.assertEqual(path.read_bytes(),b"original input")

    def test_held_parent_fd_cannot_be_redirected_by_transient_directory_swap(self):
        sub=self.root/"held-parent";sub.mkdir()
        path=sub/"owned";path.write_bytes(b"original input")
        alternative=self.root/"alternative-parent";alternative.mkdir()
        (alternative/"owned").write_bytes(b"alternate input")
        retired=self.root/"retired-held-parent"
        actual_open=os.open
        seen=[]
        def swapped(name,flags,*args,**kwargs):
            if str(name)=="owned" and kwargs.get("dir_fd") is not None and not seen:
                seen.append(True)
                sub.rename(retired)
                alternative.rename(sub)
                try:
                    return actual_open(name,flags,*args,**kwargs)
                finally:
                    sub.rename(alternative)
                    retired.rename(sub)
            return actual_open(name,flags,*args,**kwargs)
        with mock.patch.object(d.os,"open",side_effect=swapped):
            with d.held_regular(path) as (stream,info):
                self.assertEqual(stream.read(),b"original input")
        self.assertEqual(seen,[True])
        self.assertEqual(path.read_bytes(),b"original input")
        self.assertEqual((alternative/"owned").read_bytes(),b"alternate input")

    def test_every_nested_ancestor_remains_bound_after_read(self):
        outer=self.root/"outer";inner=outer/"inner"
        inner.mkdir(parents=True)
        path=inner/"owned";path.write_bytes(b"original input")
        with self.assertRaises(d.InvalidJournal):
            with d.held_regular(path) as (stream,info):
                self.assertEqual(stream.read(),b"original input")
                outer.rename(self.root/"retired-outer")
                inner.mkdir(parents=True)
                (inner/"owned").write_bytes(b"original input")



class SelfReportedContextControls(unittest.TestCase):
    def test_self_context_retains_every_explicit_context_output(self):
        for mode in (0, 1):
            for seconds in (15, 20, 180):
                with self.subTest(mode=mode, seconds=seconds):
                    f = Fixture().base().run(args=(1, 2, seconds, 0, mode)).run(
                        ident=4, args=(1, 2, seconds, 0, 1-mode))
                    explicit = f.parse(split=63)
                    actual = f.parse(driver=None, split=63)
                    provenance = actual.pop("driver_pid_provenance")
                    self.assertEqual(actual, explicit)
                    self.assertEqual(provenance["first_complete_valid_run_record"], 2)
                    self.assertTrue(provenance["context_available"])
                    self.assertFalse(provenance["external_process_identity_proved"])
                    self.assertEqual(provenance["kind"], "journal-self-context-consistency-only")

    def test_later_complete_run_cannot_change_frozen_self_context(self):
        f = Fixture().base().run().run(ident=4, driver=DRIVER+1)
        with self.assertRaises(d.InvalidJournal) as caught:
            f.parse(driver=None)
        report = caught.exception.report
        self.assertEqual(report["original_driver_pid_u64"], str(DRIVER))
        self.assertEqual(report["driver_pid_provenance"]["first_complete_valid_run_record"], 2)
        self.assertIn("different driver", report["malformed"]["message"])
        self.assertFalse(report["scope"]["whole_cold_qualified"])

    def test_partial_first_run_does_not_publish_a_pid(self):
        f = Fixture().base().run()
        report = f.parse(driver=None, logical=f.logical[:-1], split=7)
        self.assertIsNone(report["original_driver_pid_u64"])
        self.assertFalse(report["driver_pid_provenance"]["context_available"])
        self.assertIsNone(report["driver_pid_provenance"]["first_complete_valid_run_record"])
        self.assertFalse(report["all_plan_records_and_physical_frames_complete"])

    def test_bad_complete_first_run_does_not_publish_a_pid(self):
        args=(1, 2, 20, 0, 0)
        bad_request=request(args, argv=(b"wrong-argv",))
        f=Fixture().base().add(5, 3, args, payload(),
            run_result(args, request_override=bad_request), failure=1)
        report=f.parse(driver=None)
        self.assertIsNone(report["original_driver_pid_u64"])
        self.assertFalse(report["driver_pid_provenance"]["context_available"])
        self.assertFalse(report["run_custody"][0]["decoded"])
        self.assertFalse(report["all_plan_records_and_physical_frames_complete"])

    def test_no_complete_run_leaves_context_absent_and_bad_pid_refuses(self):
        report=Fixture().base().parse(driver=None)
        self.assertIsNone(report["original_driver_pid_u64"])
        self.assertFalse(report["driver_pid_provenance"]["context_available"])
        self.assertTrue(report["all_plan_records_and_physical_frames_complete"])
        for pid in (0, 1, 2147483648):
            with self.subTest(pid=pid), self.assertRaises(d.InvalidJournal) as caught:
                Fixture().base().run(driver=pid).parse(driver=None)
            self.assertIsNone(caught.exception.report["original_driver_pid_u64"])
            self.assertFalse(caught.exception.report["driver_pid_provenance"]["context_available"])

if __name__=="__main__":
    unittest.main(verbosity=2)
