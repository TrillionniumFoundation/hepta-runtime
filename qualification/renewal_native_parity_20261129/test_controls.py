"""State mapping and actual small child ownership controls; no real checkpoints."""
import copy
from fractions import Fraction
import json
import os
from pathlib import Path
import signal
import sys
import tempfile
import unittest
from unittest import mock

import native_parity_compare as c
import native_parity_io as owned


def state(tick):
    return dict(tick=tick,budget=3,pending=None,broken=False,last_symbol=-1,
        last_reliability=0.,history=[],elapsed=float(tick),charges=0.,terminal=False,submitted=None)


def number(numerator, exponent=0):
    return dict(coefficient_hex=format(numerator,"x"),exponent2=exponent)


def fixture():
    states=[state(1),state(0),state(1)]
    states[0]["charges"]=0.125
    terminal_mask=[True,False,False,False,True,True]
    root_mask=[True,True,False,False,True,True]
    graph=dict(states=states,initial=1,order=[1,0,2],
        masks=[terminal_mask,root_mask,terminal_mask],
        terminal=[[0.,0.,0.,0.,.5,-.5],[0.,0.,0.,0.,-.25,.25],[0.,0.,0.,0.,-.75,.75]],
        edges=[[[],[],[]],[[[0.,0,0.],[1.,2,0.]],[],[]],[[],[],[]]])
    hidden=[[0.]*48+[1.] for _ in states]
    scores=[[0.,2.,0.,0.,-.5,.5] for _ in states]
    profile=dict(values=[Fraction(-1,2),Fraction(3,4),Fraction(3,4)],
        optimal_actions=[(5,),(1,),(5,)],chosen=[5,1,5],support=(1,2),
        all_chosen_support_optima_unique=True)
    nodes=[]
    for i in (1,2):
        nodes.append(dict(state=states[i],state_bits_sha256=c.digest(c.state_bytes(states[i])),
            hidden=hidden[i],network_scores=scores[i],legal=graph["masks"][i],
            terminal_payoffs=[graph["terminal"][i][a] for a in c.TERMINAL],
            fixed_terminal_action=5,policy_action=1 if i==1 else 5,
            continuations=[dict(action=1,outcomes=[dict(target=1,probability=1.,fee=0.)])] if i==1 else []))
    exact_nodes=[dict(upper_value=number(3,-2),current_policy_value=number(3,-2),
        optimal_action_mask=1<<a,canonical_optimal_action=a,current_policy_action=a) for a in (1,5)]
    response=dict(schema="hepta.renewal.private-native-graph-probe.v1",
        source_authority_granted=False,weight_writes=0,production_promotions=0,
        graph=dict(identity=dict(content_sha256="0"*64),nodes=nodes),
        envelope=dict(identity=dict(graph_content_sha256="0"*64),nodes=exact_nodes,
            canonical_positive_support=[True,True],all_optimal_positive_union=[True,True],
            unique_optimum_on_canonical_support=True,initial_upper_minus_current=number(0)))
    return graph,hidden,scores,profile,profile["values"],response


class MappingControls(unittest.TestCase):
    def test_full_state_words_keep_signed_zero_history_and_pending(self):
        a=state(0); b=copy.deepcopy(a); b["charges"]=-0.
        self.assertNotEqual(c.state_bytes(a),c.state_bytes(b))
        b=copy.deepcopy(a); b["pending"]=dict(source_tick=0,due_tick=1)
        self.assertNotEqual(c.state_bytes(a),c.state_bytes(b))
        b=copy.deepcopy(a); b["history"]=[dict(source_tick=0,observation_tick=1,observation=0,reliability=.5)]
        self.assertNotEqual(c.state_bytes(a),c.state_bytes(b))
        with self.assertRaises(ValueError):c.state_bytes(dict(a,ignored=True))

    def test_original_row_order_and_zero_edge_only_state_do_not_alias_native_rows(self):
        result=c.compare(*fixture(),{})
        self.assertTrue(result["parity_pass"])
        self.assertEqual(result["original_total_states"],3)
        self.assertEqual(result["native_states"],2)
        self.assertEqual(result["original_zero_edge_only_states"],1)

    def test_one_hidden_word_and_one_edge_word_are_visible_failures(self):
        data=fixture(); data[-1]["graph"]["nodes"][0]["hidden"]=data[1][1].copy()
        data[-1]["graph"]["nodes"][0]["hidden"][0]=-0.
        result=c.compare(*data,{})
        self.assertFalse(result["parity_pass"])
        self.assertEqual(result["hidden"]["mismatched_words"],1)
        data=fixture(); data[-1]["graph"]["nodes"][0]["continuations"][0]["outcomes"][0]["fee"]=.125
        result=c.compare(*data,{})
        self.assertFalse(result["parity_pass"])
        self.assertEqual(result["failures"]["positive_edges"]["count"],1)

    def test_gap_and_exact_policy_claim_are_checked_independently(self):
        data=fixture(); data[-1]["envelope"]["initial_upper_minus_current"]=number(1)
        self.assertFalse(c.compare(*data,{})["parity_pass"])
        data=fixture();data[-1]["envelope"]["nodes"][0]["current_policy_action"]=5
        self.assertEqual(c.compare(*data,{})["failures"]["exact_policy_action"]["count"],1)

    def test_native_key_or_negative_target_cannot_relabel_a_node(self):
        data=fixture();data[-1]["graph"]["nodes"][0]["state_bits_sha256"]="f"*64
        with self.assertRaises(ValueError):c.compare(*data,{})
        data=fixture();data[-1]["graph"]["nodes"][0]["continuations"][0]["outcomes"][0]["target"]=-1
        with self.assertRaises(ValueError):c.compare(*data,{})

    def test_dyadic_word_checks_do_not_round_or_accept_noncanonical_pairs(self):
        self.assertEqual(c.dyadic(number(1,-2148)),Fraction(1,1<<2148))
        self.assertEqual(c.dyadic(number(-3,-2)),Fraction(-3,4))
        with self.assertRaises(ValueError):c.dyadic(number(2,0))
        with self.assertRaises(ValueError):c.fword(float("nan"))


@unittest.skipUnless(os.name=="posix" and hasattr(os,"pidfd_open"),"reviewed Linux owner")
class OwnedChildControls(unittest.TestCase):
    def test_actual_exit_is_reaped_and_claim_was_durable(self):
        with tempfile.TemporaryDirectory() as root:
            directory=Path(root)/"attempt"
            result=owned.native_once(Path("/bin/true"),{},directory,dict(control=True),wall_seconds=1)
            self.assertTrue(result["complete"])
            self.assertTrue(result["child_reaped"])
            self.assertTrue((directory/"CLAIM_BEFORE_FORK.json").exists())
            self.assertGreaterEqual(result["waited_child_cpu_seconds"],0)
            print("PARITY_CHILD_CONTROL "+json.dumps(result,sort_keys=True))

    def test_actual_timeout_is_killed_reaped_and_not_complete(self):
        with tempfile.TemporaryDirectory() as root:
            sleeper=Path(root)/"controlled-sleeper"
            sleeper.write_text("#!"+sys.executable+"\nimport select\nselect.select([],[],[],2)\n")
            sleeper.chmod(0o700)
            result=owned.native_once(sleeper,{},Path(root)/"attempt",dict(control=True),wall_seconds=.01)
            self.assertTrue(result["timed_out"])
            self.assertTrue(result["child_reaped"])
            self.assertTrue(result["cleanup_certain"])
            self.assertFalse(result["complete"])
            print("PARITY_CHILD_CONTROL "+json.dumps(result,sort_keys=True))

    def test_lost_wait_ack_and_missing_pidfd_never_send_numeric_signal(self):
        actual_wait=os.wait4
        reaped=[]; polls=[]
        with tempfile.TemporaryDirectory() as root:
            release=Path(root)/"release"
            child=Path(root)/"controlled-child"
            child.write_text("#!"+sys.executable+"\nfrom pathlib import Path\nimport select\n"
                +"while not Path("+repr(str(release))+").exists(): select.select([],[],[],.005)\n")
            child.chmod(0o700)
            def lost_ack(pid, flags):
                if not polls:
                    got,status,usage=actual_wait(pid,os.WNOHANG)
                    self.assertEqual(got,0)  # Child cannot exit until this owner releases it.
                    polls.append(got);release.write_text("go")
                    return got,status,usage
                got,status,usage=actual_wait(pid,0)
                reaped.append((got,status,usage.ru_utime+usage.ru_stime))
                raise ChildProcessError("injected lost real wait4 acknowledgement after a live poll")
            with mock.patch.object(os,"pidfd_open",side_effect=OSError("injected")), \
                 mock.patch.object(os,"wait4",side_effect=lost_ack), \
                 mock.patch.object(os,"kill",side_effect=AssertionError("must not signal reused PID")) as kill:
                result=owned.native_once(child,{},Path(root)/"attempt",dict(control=True),wall_seconds=1)
            self.assertEqual(polls,[0])
            self.assertEqual(len(reaped),1)
            self.assertEqual(kill.call_count,0)
            self.assertFalse(result["cleanup_certain"])
            self.assertFalse(result["child_reaped"])
            self.assertFalse(result["complete"])
            self.assertIsNone(result["waited_child_cpu_seconds"])
            print("PARITY_CHILD_CONTROL "+json.dumps(dict(result,
                independent_control_reaped=reaped,real_live_poll_observed=True),sort_keys=True))



if __name__=="__main__":
    unittest.main()
