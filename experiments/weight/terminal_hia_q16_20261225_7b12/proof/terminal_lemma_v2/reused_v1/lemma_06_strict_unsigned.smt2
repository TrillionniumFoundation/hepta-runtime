; benchmark generated from python API
(set-info :status unknown)
(declare-fun strict_schema_y () (_ BitVec 64))
(declare-fun strict_schema_x () (_ BitVec 64))
(assert
 (let (($x335 (bvult strict_schema_x strict_schema_y)))
(let (($x334 (and (bvule strict_schema_x strict_schema_y) (not (= strict_schema_x strict_schema_y)))))
(not (= $x334 $x335)))))
(check-sat)
