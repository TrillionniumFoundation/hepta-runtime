; benchmark generated from python API
(set-info :status unknown)
(declare-fun parent_action () (_ BitVec 64))
(declare-fun probability_bits () (_ BitVec 64))
(assert
 (let (($x50 (= (_ bv4 64) parent_action)))
(let ((?x25 ((_ to_fp 11 53) probability_bits)))
(let (($x39 (fp.gt ?x25 (fp #b0 #b01111111110 #x0000000000000))))
(let (($x34 (fp.leq ?x25 (fp #b0 #b01111111111 #x0000000000000))))
(let (($x32 (not (fp.isInfinite ?x25))))
(let (($x30 (not (fp.isNaN ?x25))))
(let (($x35 (and $x30 $x32 (fp.geq ?x25 (_ +zero 11 53)) $x34)))
(and $x35 $x39 $x50)))))))))
(check-sat)
