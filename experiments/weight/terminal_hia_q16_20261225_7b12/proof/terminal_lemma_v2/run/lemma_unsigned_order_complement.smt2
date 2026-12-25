; benchmark generated from python API
(set-info :status unknown)
(declare-fun word_x () (_ BitVec 64))
(declare-fun word_y () (_ BitVec 64))
(assert
 (not (= (bvult word_x word_y) (not (bvule word_y word_x)))))
(check-sat)
