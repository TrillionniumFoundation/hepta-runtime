"""Closed external projection for the original seven NativeRead seed calls.

No source module is imported here and no native work happens during projection.
The caller must first admit the complete original production module and reader,
then keep all their original source/input/owner checks around actual execution.
"""
from __future__ import annotations
import ast
import copy
import hashlib
from pathlib import Path

PRODUCER = {"bytes":61043,"sha256":"d45a8143cdece865893f49510eaaf182bff2c61d2503e6da91dbfeb0614fc679"}
READER={'bytes': 61923, 'sha256': '7e0828cc95cea64695ee82dd0830a5f2d35cd566ebbddf04dd2bbabce0e0b171'}
STATE_ROOT = "/home/qq/hia-native-read-rust-mcp-a79e-r1/store"
STATE_NAME = "__fixed_store_captured_state_root"
CASES = ("store-initialize","artifact-put-text","artifact-get-text",
         "artifact-put-binary","artifact-get-binary","store-seed-artifacts",
         "store-reopen-artifacts")

def require(ok, message):
    if not ok:
        raise ValueError(message)

def pin(raw):
    return {"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest()}

def tree(node):
    return ast.dump(node, include_attributes=False)

def capture_function(raw, expected, name):
    require(type(raw) is bytes and pin(raw)==expected, "independent complete source pin differs")
    text=raw.decode("utf-8")
    module=ast.parse(text)
    selected=[n for n in module.body if isinstance(n,ast.FunctionDef) and n.name==name]
    require(len(selected)==1, "unique original top-level function required")
    function=selected[0]
    require(not function.decorator_list and not any(isinstance(n,(ast.AsyncFunctionDef,ast.ClassDef)) for n in ast.walk(function)),
            "unexpected executable declaration in selected source")
    segment=ast.get_source_segment(text,function)
    require(type(segment) is str and segment, "complete original function segment required")
    start=sum(len(line.encode()) for line in text.splitlines(keepends=True)[:function.lineno-1])+function.col_offset
    end=start+len(segment.encode())
    require(raw[start:end]==segment.encode(), "original function byte coordinates differ")
    return copy.deepcopy(function),{"function":name,"source":expected,"source_offset":start,
        "source_end":end,"segment":pin(segment.encode())}

def exact_state(root):
    require(type(root) is str and root==STATE_ROOT, "independent fixed Authority state root required")
    path=Path(root)
    require(path.is_absolute() and all(p not in ("",".","..") for p in root.split("/")[1:]),
            "canonical fixed state root required")
    return path

def select_seed_prefix(function):
    stop=ast.parse("save(output / 'state-before-read.json', canonical(state_snapshot(output / 'state')))").body[0]
    indices=[i for i,node in enumerate(function.body) if tree(node)==tree(stop)]
    require(len(indices)==1, "original seed prefix boundary differs")
    result=copy.deepcopy(function);result.body=result.body[:indices[0]+1]
    require(not any(isinstance(n,ast.Constant) and n.value=="state-after-read.json" for n in ast.walk(result)),
            "ordinary read tail entered seed projection")
    return result,indices[0]+1

def project_state(function, base_name, expected_count):
    original=copy.deepcopy(function)
    old=ast.parse(base_name+" / 'state'",mode="eval").body
    require(not any(isinstance(n,ast.Name) and n.id==STATE_NAME for n in ast.walk(function)),
            "reserved fixed-state binding exists in original source")
    class Change(ast.NodeTransformer):
        count=0
        def visit_BinOp(self,node):
            if tree(node)==tree(old):
                self.count+=1
                return ast.copy_location(ast.Name(id=STATE_NAME,ctx=ast.Load()),node)
            return self.generic_visit(node)
    transform=Change();revised=transform.visit(copy.deepcopy(function))
    require(transform.count==expected_count, "exact state-coordinate projection count differs")
    class Restore(ast.NodeTransformer):
        count=0
        def visit_Name(self,node):
            if node.id==STATE_NAME:
                require(type(node.ctx) is ast.Load, "unexpected fixed-state write")
                self.count+=1
                return ast.copy_location(copy.deepcopy(old),node)
            return node
    inverse=Restore();restored=inverse.visit(copy.deepcopy(revised))
    require(inverse.count==expected_count and tree(restored)==tree(original),
            "complete selected function AST inverse differs")
    return ast.fix_missing_locations(revised),transform.count

def prepare(producer_raw, reader_raw, state_root):
    """Return only the three explicitly reviewed AST projections and provenance.

    This is not admission of a source namespace, an installed program, a phase,
    a completed owner or a native result. The execution observer must establish
    those independently before compiling these statements in captured globals.
    """
    fixed=exact_state(state_root)
    owned,owned_source=capture_function(producer_raw,PRODUCER,"owned_call")
    original_cases,cases_source=capture_function(producer_raw,PRODUCER,"run_cases")
    cases,statement_count=select_seed_prefix(original_cases)
    verify,verify_source=capture_function(reader_raw,READER,"verify_call")
    owned,owned_count=project_state(owned,"output",1)
    cases,cases_count=project_state(cases,"output",4)
    verify,verify_count=project_state(verify,"products",1)
    for function in (owned,cases,verify):
        require(not any(isinstance(n,ast.Name) and isinstance(n.ctx,ast.Store)
                        and n.id==STATE_NAME for n in ast.walk(function)),
                "fixed-state rebinding is forbidden")
    # Both the real CLI-selected executable and the original owner remain in
    # owned_call. This projection never substitutes an executor or a database.
    original_owner_tokens=("run_owned","completed_owner","observe_call")
    owned_text=ast.unparse(owned)
    require("run_owned" in owned_text and "completed_owner" in owned_text
            and "--observe-call" in owned_text and "qualification_seconds=20" in owned_text
            and "cleanup_seconds=3" in owned_text, "original owned call boundary changed")
    calls=ast.Module(body=[owned,cases],type_ignores=[])
    validator=ast.Module(body=[verify],type_ignores=[])
    metadata={
        "schema":"hepta.audit.native-read-fixed-store-function-projection.v1",
        "fixed_state_root":str(fixed),
        "state_binding_name":STATE_NAME,
        "source_namespaces_admitted":False,
        "actual_native_calls":0,
        "actual_artifacts_observed":False,
        "runtime_owner_observed":False,
        "whole_worker_release_qualified":False,
        "original_seed_cases":list(CASES),
        "selected_source_prefix_only":True,
        "ordinary_read_tail_selected":False,
        "original_run_cases_prefix_statements":statement_count,
        "original_functions":[owned_source,cases_source,verify_source],
        "state_coordinate_replacements":{"owned_call":owned_count,"run_cases_prefix":cases_count,
                                         "verify_call":verify_count},
        "exact_selected_ast_inverse":True,
        "producer_source_unmodified":True,
        "original_budgets":{"native_seconds":3,"owner_seconds":20,"cleanup_seconds":3,
                            "CPU_seconds":10,"address_bytes":2<<30,
                            "output_bytes":8<<20,"file_bytes":(64<<20)+4096},
        "required_execution_boundaries":[
            "independent same-pair full Core/Runtime rows, package map and nine phase slots",
            "actual same-pair ordinary complete report and original terminal/full streams",
            "captured authentic producer namespace and all original snapshot/recheck_inputs",
            "new canonical Authority.worker_state_root and original installed27/capsule",
            "seven original private --observe-call executions with original20/3 owner",
            "actual full request/owner/stdout/stderr/native entry/pipe/child reaping checks",
            "final installed/source/input recheck and exactly two native-published artifact bytes"
        ]
    }
    return {
        "calls_ast":ast.fix_missing_locations(calls),
        "verify_ast":ast.fix_missing_locations(validator),
        "globals":{STATE_NAME:fixed},
        "metadata":metadata
    }
