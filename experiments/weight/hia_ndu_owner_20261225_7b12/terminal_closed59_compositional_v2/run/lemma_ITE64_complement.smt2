; benchmark generated from python API
(set-info :status unknown)
(declare-fun ITE_x_64 () (_ BitVec 64))
(declare-fun ITE_y_64 () (_ BitVec 64))
(declare-fun ITE_condition_64 () Bool)
(assert
 (let ((?x418 (ite ITE_condition_64 ITE_y_64 ITE_x_64)))
(let ((?x382 (ite (not ITE_condition_64) ITE_x_64 ITE_y_64)))
(not (and (= ?x382 ?x418))))))
(check-sat)
