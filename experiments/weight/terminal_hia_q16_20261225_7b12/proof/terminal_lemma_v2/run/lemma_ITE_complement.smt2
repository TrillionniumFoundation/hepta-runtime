; benchmark generated from python API
(set-info :status unknown)
(declare-fun word_x () (_ BitVec 64))
(declare-fun word_y () (_ BitVec 64))
(declare-fun word_condition () Bool)
(assert
 (let ((?x252 (ite word_condition word_y word_x)))
(let ((?x249 (ite (not word_condition) word_x word_y)))
(not (= ?x249 ?x252)))))
(check-sat)
