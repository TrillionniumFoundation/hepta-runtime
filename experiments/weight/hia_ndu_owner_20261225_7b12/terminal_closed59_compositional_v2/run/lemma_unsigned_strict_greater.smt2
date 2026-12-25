; benchmark generated from python API
(set-info :status unknown)
(declare-fun strict_y () (_ BitVec 64))
(declare-fun strict_x () (_ BitVec 64))
(assert
 (let (($x379 (not (bvule strict_x strict_y))))
(let (($x413 (and (bvuge strict_x strict_y) (not (= strict_x strict_y)))))
(not (and (= $x413 $x379))))))
(check-sat)
