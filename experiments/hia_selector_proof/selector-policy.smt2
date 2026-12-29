(declare-fun abi_word_5 () (_ BitVec 64))
(declare-fun abi_word_0 () (_ BitVec 64))
(declare-fun abi_word_4 () (_ BitVec 64))
(declare-fun abi_word_2 () (_ BitVec 64))
(declare-fun abi_word_3 () (_ BitVec 64))
(declare-fun abi_word_1 () (_ BitVec 64))
(assert (let ((a!1 (bvor (ite (= abi_word_1 #x0000000000000000)
                      #xffffffffffffffff
                      #xfffffffffffffffe)
                 (ite (bvule abi_word_1 (bvadd abi_word_1 abi_word_3))
                      #xfffffffffffffffe
                      #xffffffffffffffff)))
      (a!2 (bvor (ite (= abi_word_2 #x0000000000000000)
                      #xffffffffffffffff
                      #xfffffffffffffffe)
                 (ite (bvule abi_word_2 (bvadd abi_word_2 abi_word_4))
                      #xfffffffffffffffe
                      #xffffffffffffffff)))
      (a!4 (bvnot (bvor (ite (= abi_word_0 #xffffffffffffffff)
                             #xffffffffffffffff
                             #xfffffffffffffffe)
                        (ite (= abi_word_5 #x0000000000000000)
                             #xffffffffffffffff
                             #xfffffffffffffffe)
                        (ite (bvule abi_word_5 abi_word_0)
                             #xfffffffffffffffe
                             #xffffffffffffffff))))
      (a!11 (and (distinct ((_ zero_extend 2) abi_word_0)
                           #b001111111111111111111111111111111111111111111111111111111111111111)
                 (distinct ((_ zero_extend 2) abi_word_0)
                           #b000000000000000000000000000000000000000000000000000000000000000000)
                 (distinct ((_ zero_extend 2) abi_word_5)
                           #b000000000000000000000000000000000000000000000000000000000000000000)
                 (bvule ((_ zero_extend 2) abi_word_5)
                        ((_ zero_extend 2) abi_word_0))))
      (a!12 (ite (or (= ((_ zero_extend 2) abi_word_1)
                        #b000000000000000000000000000000000000000000000000000000000000000000)
                     (= ((_ zero_extend 2) abi_word_1)
                        #b001111111111111111111111111111111111111111111111111111111111111111)
                     (= ((_ zero_extend 2) abi_word_3)
                        #b001111111111111111111111111111111111111111111111111111111111111111))
                 #b100000000000000000000000000000000000000000000000000000000000000000
                 (bvadd ((_ zero_extend 2) abi_word_1)
                        ((_ zero_extend 2) abi_word_3))))
      (a!13 (ite (or (= ((_ zero_extend 2) abi_word_2)
                        #b000000000000000000000000000000000000000000000000000000000000000000)
                     (= ((_ zero_extend 2) abi_word_2)
                        #b001111111111111111111111111111111111111111111111111111111111111111)
                     (= ((_ zero_extend 2) abi_word_4)
                        #b001111111111111111111111111111111111111111111111111111111111111111))
                 #b100000000000000000000000000000000000000000000000000000000000000000
                 (bvadd ((_ zero_extend 2) abi_word_2)
                        ((_ zero_extend 2) abi_word_4)))))
(let ((a!3 (bvule (ite (= (bvnot a!1) #x0000000000000000)
                       #xffffffffffffffff
                       (bvadd abi_word_1 abi_word_3))
                  (ite (= (bvnot a!2) #x0000000000000000)
                       #xffffffffffffffff
                       (bvadd abi_word_2 abi_word_4))))
      (a!5 (ite (= a!4 #x0000000000000000)
                #x0000000000000000
                (bvadd abi_word_0 (bvmul #xffffffffffffffff abi_word_5))))
      (a!8 (bvule (ite (= (bvnot a!2) #x0000000000000000)
                       #xffffffffffffffff
                       (bvadd abi_word_2 abi_word_4))
                  (ite (= (bvnot a!1) #x0000000000000000)
                       #xffffffffffffffff
                       (bvadd abi_word_1 abi_word_3))))
      (a!14 (and a!11
                 (bvult a!12 a!13)
                 (bvule a!12
                        (bvsub ((_ zero_extend 2) abi_word_0)
                               ((_ zero_extend 2) abi_word_5)))))
      (a!15 (and a!11
                 (bvult a!13 a!12)
                 (bvule a!13
                        (bvsub ((_ zero_extend 2) abi_word_0)
                               ((_ zero_extend 2) abi_word_5))))))
(let ((a!6 (bvule (ite (= (bvnot a!2) #x0000000000000000)
                       #xffffffffffffffff
                       (bvadd abi_word_2 abi_word_4))
                  a!5))
      (a!9 (bvule (ite (= (bvnot a!1) #x0000000000000000)
                       #xffffffffffffffff
                       (bvadd abi_word_1 abi_word_3))
                  a!5)))
(let ((a!7 (= (bvnot (bvor (ite a!3 #xffffffffffffffff #xfffffffffffffffe)
                           (ite a!6 #xfffffffffffffffe #xffffffffffffffff)))
              #x0000000000000000))
      (a!10 (= (bvnot (bvor (ite a!8 #xffffffffffffffff #xfffffffffffffffe)
                            (ite a!9 #xfffffffffffffffe #xffffffffffffffff)))
               #x0000000000000000)))
(let ((a!16 (distinct (ite true
                           (ite a!7
                                (ite a!10 #x0000000000000000 #x0000000000000001)
                                #x0000000000000002)
                           #x0000000000000000)
                      (ite a!14
                           #x0000000000000001
                           (ite a!15 #x0000000000000002 #x0000000000000000)))))
  (or (not (or true false)) false a!16)))))))

(check-sat)
