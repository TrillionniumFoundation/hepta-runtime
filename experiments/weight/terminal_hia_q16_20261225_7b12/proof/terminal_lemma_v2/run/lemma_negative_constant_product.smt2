; benchmark generated from python API
(set-info :status unknown)
(declare-fun scalar_word_t () (_ BitVec 64))
(assert
 (let ((?x244 (bvmul (_ bv18446744073709551615 64) (bvmul (_ bv327680 64) scalar_word_t))))
(let ((?x242 (bvmul (_ bv18446744073709223936 64) scalar_word_t)))
(not (= ?x242 ?x244)))))
(check-sat)
