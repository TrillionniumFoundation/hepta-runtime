; benchmark generated from python API
(set-info :status unknown)
(declare-fun probability_bits () (_ BitVec 64))
(assert
 (let ((?x25 ((_ to_fp 11 53) probability_bits)))
(let (($x34 (fp.leq ?x25 (fp #b0 #b01111111111 #x0000000000000))))
(let (($x32 (not (fp.isInfinite ?x25))))
(let (($x30 (not (fp.isNaN ?x25))))
(let (($x35 (and $x30 $x32 (fp.geq ?x25 (_ +zero 11 53)) $x34)))
(let (($x16 (= (_ bv9223372036854775808 64) probability_bits)))
(let (($x15 (bvule probability_bits (_ bv4607182418800017408 64))))
(let (($x17 (or $x15 $x16)))
(and (distinct $x17 $x35) true))))))))))
(check-sat)
