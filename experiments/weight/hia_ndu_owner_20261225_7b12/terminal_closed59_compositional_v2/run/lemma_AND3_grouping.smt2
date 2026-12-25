; benchmark generated from python API
(set-info :status unknown)
(declare-fun AND_last () Bool)
(declare-fun AND_second () Bool)
(declare-fun AND_first () Bool)
(assert
 (let (($x399 (and (and AND_first AND_second) AND_last)))
(let (($x402 (and AND_first AND_second AND_last)))
(not (and (= $x402 $x399))))))
(check-sat)
