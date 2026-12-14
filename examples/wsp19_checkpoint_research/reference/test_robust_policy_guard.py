"""Independent finite-enumeration and trajectory controls for the reference gate."""
from fractions import Fraction as F
import itertools
import unittest
from robust_policy_guard import Action, Edge, bounds, extremum, guard, rational

def terminal(value):
    return Action(F(value),F(value))

def two_branch(low,high):
    return Action(F(0),F(0),(Edge(1,F(low),F(high)),Edge(2,1-F(high),1-F(low))))

class GuardTests(unittest.TestCase):
    def test_rejects_optimistic_model_only_gain(self):
        graph=[(terminal('1/2'),two_branch('1/10','9/10')),(terminal(1),),(terminal(0),)]
        result=guard(graph,[0,0,0],[1,0,0])
        self.assertEqual(result['policy'],[0,0,0])
        self.assertEqual(result['checks'][0]['sufficient_advantage_lower'],'-2/5')
        self.assertFalse(result['actual_model_containment_verified'])

    def test_accepts_and_preserves_across_grid_models(self):
        graph=[(terminal('1/2'),two_branch('3/5','9/10')),(terminal(1),),(terminal(0),)]
        result=guard(graph,[0,0,0],[1,0,0])
        self.assertEqual(result['policy'],[1,0,0])
        self.assertEqual(result['guarded_root_interval'],['3/5','9/10'])
        for p in (F(i,100) for i in range(60,91)):
            exact=[(terminal('1/2'),two_branch(p,p)),graph[1],graph[2]]
            self.assertGreaterEqual(bounds(exact,result['policy'])[0][0],bounds(exact,[0,0,0])[0][0])

    def test_simultaneous_downstream_improvement(self):
        to1=Action(F(0),F(0),(Edge(1,F(1),F(1)),))
        to2=Action(F(0),F(0),(Edge(2,F(1),F(1)),))
        graph=[(to1,to2),(terminal('1/5'),),(terminal('3/10'),terminal('1/2'))]
        result=guard(graph,[0,0,0],[1,0,1])
        self.assertEqual(result['policy'],[1,0,1])
        self.assertEqual(result['baseline_root_interval'],['1/5','1/5'])
        self.assertEqual(result['guarded_root_interval'],['1/2','1/2'])

    def test_sub_ulp_difference_is_not_lost(self):
        result=guard([(terminal(F(2**53)+1),terminal(2**53))],[0],[1])
        self.assertEqual(result['policy'],[0])
        self.assertEqual(result['checks'][0]['sufficient_advantage_lower'],'-1')

    def test_box_simplex_matches_independent_vertex_enumeration(self):
        edges=(Edge(0,F(0),F(1,2)),Edge(1,F(1,4),F(3,4)),Edge(2,F(0),F(1,2)))
        values=[F(-3,2),F(2,3),F(7,4)]; candidates=[]
        for weights in itertools.product((F(i,4) for i in range(5)),repeat=3):
            if sum(weights)==1 and all(e.lower<=p<=e.upper for e,p in zip(edges,weights)):
                candidates.append(sum(p*v for p,v in zip(weights,values)))
        self.assertEqual((extremum(edges,values,False),extremum(edges,values,True)),
                         (min(candidates),max(candidates)))

    def test_invalid_graphs_fail_before_certificate(self):
        invalid=[[(Action(F(0),F(0),(Edge(0,F(1),F(1)),)),)],
                 [(two_branch('4/5','9/10'),),(terminal(0),)],
                 [(Action(F(0),F(0),(Edge(1,F(1,10),F(1,5)),)),),(terminal(0),)],
                 [(Action(F(1),F(0)),)]]
        for graph in invalid:
            with self.subTest(graph=graph),self.assertRaises(ValueError):
                guard(graph,[0]*len(graph),[0]*len(graph))
        for x in (True,float('nan'),float('inf')):
            with self.assertRaises(ValueError): rational(x)

    def test_margin_rejects_tiny_benefit(self):
        result=guard([(terminal(0),terminal('1/100'))],[0],[1],F(1,10))
        self.assertEqual(result['policy'],[0])

    def test_outcome_fees_change_the_extremizing_order(self):
        edges=(Edge(0,F(0),F(1),F(3)),Edge(1,F(0),F(1),F(0)))
        values=[F(2),F(0)]
        self.assertEqual((extremum(edges,values,False),extremum(edges,values,True)),(F(-1),F(0)))

    def test_certificate_is_for_selected_policy_not_all_proposed_changes(self):
        # Jointly beneficial changes need not both pass baseline-continuation checks.
        to1=Action(F(0),F(0),(Edge(1,F(1),F(1)),))
        graph=[(terminal(1),to1),(terminal(0),terminal(2))]
        result=guard(graph,[0,0],[1,1])
        self.assertEqual(result['policy'],[0,1])
        self.assertEqual(bounds(graph,[1,1])[0][0],2)
        self.assertEqual(bounds(graph,result['policy'])[0][0],1)
        self.assertTrue(result['nondecrease_for_every_supplied_model'])

    def test_coupled_benefit_can_be_rejected_by_rectangular_envelope(self):
        # If both rewards share theta, the second always gains 1/10, but their
        # separate intervals discard that relation and conservatively reject.
        graph=[(Action(F(0),F(1)),Action(F(1,10),F(11,10)))]
        result=guard(graph,[0],[1])
        self.assertEqual(result['policy'],[0])
        self.assertEqual(result['checks'][0]['sufficient_advantage_lower'],'-9/10')

    def test_positive_local_margin_does_not_guarantee_root_gain(self):
        # The improved state is legal but unreachable under either root policy.
        to2=Action(F(0),F(0),(Edge(1,F(0),F(0)),Edge(2,F(1),F(1))))
        graph=[(to2,),(terminal(0),terminal(2)),(terminal(0),)]
        result=guard(graph,[0,0,0],[0,1,0],F(1))
        self.assertEqual(result['policy'],[0,1,0])
        self.assertEqual(result['baseline_root_interval'],['0','0'])
        self.assertEqual(result['guarded_root_interval'],['0','0'])

if __name__=='__main__':
    unittest.main()
