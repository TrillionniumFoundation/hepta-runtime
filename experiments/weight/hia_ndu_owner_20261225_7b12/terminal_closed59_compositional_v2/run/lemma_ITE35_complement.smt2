; benchmark generated from python API
(set-info :status unknown)
(declare-fun ITE_x_35 () (_ BitVec 35))
(declare-fun ITE_y_35 () (_ BitVec 35))
(declare-fun ITE_condition_35 () Bool)
(assert
 (let ((?x411 (ite ITE_condition_35 ITE_y_35 ITE_x_35)))
(let ((?x409 (ite (not ITE_condition_35) ITE_x_35 ITE_y_35)))
(not (and (= ?x409 ?x411))))))
(check-sat)
