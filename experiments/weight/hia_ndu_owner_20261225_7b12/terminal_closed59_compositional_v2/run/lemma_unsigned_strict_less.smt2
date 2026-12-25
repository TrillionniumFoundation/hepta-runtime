; benchmark generated from python API
(set-info :status unknown)
(declare-fun strict_y () (_ BitVec 64))
(declare-fun strict_x () (_ BitVec 64))
(assert
 (let (($x482 (bvuge strict_x strict_y)))
(let (($x512 (not $x482)))
(let (($x475 (not (= strict_x strict_y))))
(let (($x417 (bvule strict_x strict_y)))
(let (($x478 (and $x417 $x475)))
(not (and (= $x478 $x512)))))))))
(check-sat)
