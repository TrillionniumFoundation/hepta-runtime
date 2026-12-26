(declare-fun abi_word_5 () (_ BitVec 64))
(declare-fun abi_word_0 () (_ BitVec 64))
(declare-fun abi_word_3 () (_ BitVec 64))
(declare-fun abi_word_1 () (_ BitVec 64))
(declare-fun abi_word_4 () (_ BitVec 64))
(declare-fun abi_word_2 () (_ BitVec 64))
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
      (a!11 (bvand (ite (bvugt abi_word_2 #x0000000000000000)
                        #x0000000000000001
                        #x0000000000000000)
                   (ite (bvuge (bvadd abi_word_2 abi_word_4) abi_word_2)
                        #x0000000000000001
                        #x0000000000000000)
                   #x0000000000000001))
      (a!12 (bvand (ite (bvugt abi_word_1 #x0000000000000000)
                        #x0000000000000001
                        #x0000000000000000)
                   (ite (bvuge (bvadd abi_word_1 abi_word_3) abi_word_1)
                        #x0000000000000001
                        #x0000000000000000)
                   #x0000000000000001))
      (a!14 (distinct (bvand (ite (bvult abi_word_0 #xffffffffffffffff)
                                  #x0000000000000001
                                  #x0000000000000000)
                             (ite (bvugt abi_word_5 #x0000000000000000)
                                  #x0000000000000001
                                  #x0000000000000000)
                             (ite (bvuge abi_word_0 abi_word_5)
                                  #x0000000000000001
                                  #x0000000000000000)
                             #x0000000000000001
                             #x0000000000000001)
                      #x0000000000000000)))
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
      (a!13 (ite (bvult (ite (distinct a!11 #x0000000000000000)
                             (bvadd abi_word_2 abi_word_4)
                             #xffffffffffffffff)
                        (ite (distinct a!12 #x0000000000000000)
                             (bvadd abi_word_1 abi_word_3)
                             #xffffffffffffffff))
                 #x0000000000000001
                 #x0000000000000000))
      (a!15 (ite (bvule (ite (distinct a!11 #x0000000000000000)
                             (bvadd abi_word_2 abi_word_4)
                             #xffffffffffffffff)
                        (ite a!14
                             (bvsub abi_word_0 abi_word_5)
                             #x0000000000000000))
                 #x0000000000000001
                 #x0000000000000000))
      (a!16 (ite (bvult (ite (distinct a!12 #x0000000000000000)
                             (bvadd abi_word_1 abi_word_3)
                             #xffffffffffffffff)
                        (ite (distinct a!11 #x0000000000000000)
                             (bvadd abi_word_2 abi_word_4)
                             #xffffffffffffffff))
                 #x0000000000000001
                 #x0000000000000000))
      (a!17 (ite (bvule (ite (distinct a!12 #x0000000000000000)
                             (bvadd abi_word_1 abi_word_3)
                             #xffffffffffffffff)
                        (ite a!14
                             (bvsub abi_word_0 abi_word_5)
                             #x0000000000000000))
                 #x0000000000000001
                 #x0000000000000000)))
(let ((a!6 (bvule (ite (= (bvnot a!2) #x0000000000000000)
                       #xffffffffffffffff
                       (bvadd abi_word_2 abi_word_4))
                  a!5))
      (a!9 (bvule (ite (= (bvnot a!1) #x0000000000000000)
                       #xffffffffffffffff
                       (bvadd abi_word_1 abi_word_3))
                  a!5))
      (a!18 (ite (distinct (bvand a!13 a!15 #x0000000000000001)
                           #x0000000000000000)
                 #x0000000000000002
                 (ite (distinct (bvand a!16 a!17 #x0000000000000001)
                                #x0000000000000000)
                      #x0000000000000001
                      #x0000000000000000))))
(let ((a!7 (= (bvnot (bvor (ite a!3 #xffffffffffffffff #xfffffffffffffffe)
                           (ite a!6 #xfffffffffffffffe #xffffffffffffffff)))
              #x0000000000000000))
      (a!10 (= (bvnot (bvor (ite a!8 #xffffffffffffffff #xfffffffffffffffe)
                            (ite a!9 #xfffffffffffffffe #xffffffffffffffff)))
               #x0000000000000000)))
(let ((a!19 (distinct (ite true
                           (ite a!7
                                (ite a!10 #x0000000000000000 #x0000000000000001)
                                #x0000000000000002)
                           #x0000000000000000)
                      a!18)))
  (or (not (or true false)) false a!19)))))))

(check-sat)
