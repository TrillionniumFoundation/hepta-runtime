; benchmark generated from python API
(set-info :status unknown)
(declare-fun lower_modular_equality_word_1 () (_ BitVec 64))
(declare-fun lower_modular_equality_word_0 () (_ BitVec 64))
(assert
 (let (($x480 (= (bvadd (_ bv18446744073709092864 64) lower_modular_equality_word_0 lower_modular_equality_word_1) (_ bv21474836480 64))))
(let (($x469 (= lower_modular_equality_word_0 (bvadd (_ bv21475295232 64) (bvmul (_ bv18446744073709551615 64) lower_modular_equality_word_1)))))
(not (and (= $x469 $x480))))))
(check-sat)
