; benchmark generated from python API
(set-info :status unknown)
(declare-fun upper_modular_equality_word_1 () (_ BitVec 64))
(declare-fun upper_modular_equality_word_0 () (_ BitVec 64))
(assert
 (let ((?x374 (bvadd upper_modular_equality_word_0 upper_modular_equality_word_1)))
(let (($x491 (= ?x374 (_ bv21474836480 64))))
(let ((?x467 (bvmul (_ bv18446744073709551615 64) upper_modular_equality_word_1)))
(let ((?x479 (bvadd (_ bv21474836480 64) ?x467)))
(let (($x471 (= upper_modular_equality_word_0 ?x479)))
(not (and (= $x471 $x491)))))))))
(check-sat)
