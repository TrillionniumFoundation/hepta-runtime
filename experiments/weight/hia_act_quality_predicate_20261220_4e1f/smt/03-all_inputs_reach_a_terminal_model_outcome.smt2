(declare-fun initial_rsp () (_ BitVec 64))
(declare-fun abi_word_4 () (_ BitVec 64))
(declare-fun abi_word_2 () (_ BitVec 64))
(declare-fun abi_word_0 () (_ BitVec 64))
(declare-fun abi_word_3 () (_ BitVec 64))
(declare-fun abi_word_1 () (_ BitVec 64))
(declare-fun abi_word_5 () (_ BitVec 64))
(assert (bvuge initial_rsp #x0000000000004000))
(assert (bvule initial_rsp #xfffffffffffffff0))
(assert (= (bvand initial_rsp #x000000000000000f) #x0000000000000008))
(assert (let ((a!1 (ite (and (= ((_ extract 31 20) abi_word_4) #x000)
                     (bvule ((_ extract 19 0) abi_word_4) #xf4240))
                #xfffffffffffffffe
                #xffffffffffffffff))
      (a!3 (bvor (ite (bvule ((_ extract 31 0) abi_word_0)
                             ((_ extract 31 0) abi_word_4))
                      #xfffffffffffffffe
                      #xffffffffffffffff)
                 (ite (bvule ((_ extract 31 0) abi_word_2)
                             ((_ extract 31 0) abi_word_4))
                      #xfffffffffffffffe
                      #xffffffffffffffff)))
      (a!7 (bvule ((_ extract 31 0) abi_word_1)
                  (bvadd ((_ extract 31 0) abi_word_4)
                         (bvmul #xffffffff ((_ extract 31 0) abi_word_0)))))
      (a!8 (bvule ((_ extract 31 0) abi_word_3)
                  (bvadd ((_ extract 31 0) abi_word_4)
                         (bvmul #xffffffff ((_ extract 31 0) abi_word_2)))))
      (a!11 (not (bvule ((_ extract 31 0) abi_word_0)
                        (bvmul #x00000002 ((_ extract 31 0) abi_word_0)))))
      (a!13 (not (bvule (bvmul #x00000002 ((_ extract 31 0) abi_word_0))
                        (bvmul #x00000003 ((_ extract 31 0) abi_word_0)))))
      (a!15 (not (bvule (bvmul #x00000003 ((_ extract 31 0) abi_word_0))
                        (bvmul #x00000006 ((_ extract 31 0) abi_word_0)))))
      (a!17 (bvule (bvmul #x00000006 ((_ extract 31 0) abi_word_0))
                   (bvadd (bvmul #x00000006 ((_ extract 31 0) abi_word_0))
                          ((_ extract 31 0) abi_word_1))))
      (a!19 (not (bvule ((_ extract 31 0) abi_word_2)
                        (bvmul #x00000002 ((_ extract 31 0) abi_word_2)))))
      (a!21 (not (bvule (bvmul #x00000002 ((_ extract 31 0) abi_word_2))
                        (bvmul #x00000003 ((_ extract 31 0) abi_word_2)))))
      (a!23 (not (bvule (bvmul #x00000003 ((_ extract 31 0) abi_word_2))
                        (bvmul #x00000006 ((_ extract 31 0) abi_word_2)))))
      (a!25 (bvule (bvmul #x00000006 ((_ extract 31 0) abi_word_2))
                   (bvadd (bvmul #x00000006 ((_ extract 31 0) abi_word_2))
                          ((_ extract 31 0) abi_word_3))))
      (a!29 (or (not (= ((_ extract 31 20) abi_word_4) #x000))
                (bvule #xf4240 ((_ extract 19 0) abi_word_4))))
      (a!32 (or (not (bvule ((_ extract 31 0) abi_word_4)
                            ((_ extract 31 0) abi_word_0)))
                (= ((_ extract 31 0) abi_word_0) ((_ extract 31 0) abi_word_4))))
      (a!33 (or (not (bvule ((_ extract 31 0) abi_word_4)
                            ((_ extract 31 0) abi_word_2)))
                (= ((_ extract 31 0) abi_word_2) ((_ extract 31 0) abi_word_4))))
      (a!35 (bvadd (concat #x00000000 ((_ extract 31 0) abi_word_4))
                   (bvmul #xffffffffffffffff
                          (concat #x00000000 ((_ extract 31 0) abi_word_0)))))
      (a!37 (= (concat #x00000000 ((_ extract 31 0) abi_word_4))
               (bvadd #x00000000ffffffff
                      (concat #x00000000 ((_ extract 31 0) abi_word_0)))))
      (a!38 (bvadd (concat #x00000000 ((_ extract 31 0) abi_word_4))
                   (bvmul #xffffffffffffffff
                          (concat #x00000000 ((_ extract 31 0) abi_word_2)))))
      (a!40 (= (concat #x00000000 ((_ extract 31 0) abi_word_4))
               (bvadd #x00000000ffffffff
                      (concat #x00000000 ((_ extract 31 0) abi_word_2)))))
      (a!41 (bvule (bvadd ((_ extract 31 0) abi_word_4)
                          (bvmul #xffffffff ((_ extract 31 0) abi_word_0)))
                   ((_ extract 31 0) abi_word_1)))
      (a!42 (= ((_ extract 31 0) abi_word_1)
               (bvadd ((_ extract 31 0) abi_word_4)
                      (bvmul #xffffffff ((_ extract 31 0) abi_word_0)))))
      (a!43 (bvule (bvadd ((_ extract 31 0) abi_word_4)
                          (bvmul #xffffffff ((_ extract 31 0) abi_word_2)))
                   ((_ extract 31 0) abi_word_3)))
      (a!44 (= ((_ extract 31 0) abi_word_3)
               (bvadd ((_ extract 31 0) abi_word_4)
                      (bvmul #xffffffff ((_ extract 31 0) abi_word_2)))))
      (a!46 ((_ extract 63 32)
              (bvmul #x0000000000000002
                     (concat #x00000000 ((_ extract 31 0) abi_word_0)))))
      (a!49 (= (bvmul #x0000000000000002
                      (concat #x00000000 ((_ extract 31 0) abi_word_0)))
               #x00000000ffffffff))
      (a!50 (bvadd (concat #x00000000
                           (bvmul #x00000002 ((_ extract 31 0) abi_word_0)))
                   (concat #x00000000 ((_ extract 31 0) abi_word_0))))
      (a!53 (bvadd #x00000000ffffffff
                   (bvmul #xffffffffffffffff
                          (concat #x00000000 ((_ extract 31 0) abi_word_0)))))
      (a!55 (bvmul #x0000000000000002
                   (concat #x00000000
                           (bvmul #x00000003 ((_ extract 31 0) abi_word_0)))))
      (a!59 (bvadd (concat #x00000000
                           (bvmul #x00000006 ((_ extract 31 0) abi_word_0)))
                   (concat #x00000000 ((_ extract 31 0) abi_word_1))))
      (a!61 (= (bvmul #x00000006 ((_ extract 31 0) abi_word_0))
               (bvadd #xffffffff
                      (bvmul #xffffffff ((_ extract 31 0) abi_word_1)))))
      (a!63 (bvadd #x00000000ffffffff
                   (bvmul #xffffffffffffffff
                          (concat #x00000000 ((_ extract 31 0) abi_word_1)))))
      (a!65 ((_ extract 63 32)
              (bvmul #x0000000000000002
                     (concat #x00000000 ((_ extract 31 0) abi_word_2)))))
      (a!68 (= (bvmul #x0000000000000002
                      (concat #x00000000 ((_ extract 31 0) abi_word_2)))
               #x00000000ffffffff))
      (a!69 (bvadd (concat #x00000000
                           (bvmul #x00000002 ((_ extract 31 0) abi_word_2)))
                   (concat #x00000000 ((_ extract 31 0) abi_word_2))))
      (a!72 (bvadd #x00000000ffffffff
                   (bvmul #xffffffffffffffff
                          (concat #x00000000 ((_ extract 31 0) abi_word_2)))))
      (a!74 (bvmul #x0000000000000002
                   (concat #x00000000
                           (bvmul #x00000003 ((_ extract 31 0) abi_word_2)))))
      (a!78 (bvadd (concat #x00000000
                           (bvmul #x00000006 ((_ extract 31 0) abi_word_2)))
                   (concat #x00000000 ((_ extract 31 0) abi_word_3))))
      (a!80 (= (bvmul #x00000006 ((_ extract 31 0) abi_word_2))
               (bvadd #xffffffff
                      (bvmul #xffffffff ((_ extract 31 0) abi_word_3)))))
      (a!82 (bvadd #x00000000ffffffff
                   (bvmul #xffffffffffffffff
                          (concat #x00000000 ((_ extract 31 0) abi_word_3)))))
      (a!84 (bvule (bvadd (bvmul #x00000006 ((_ extract 31 0) abi_word_2))
                          ((_ extract 31 0) abi_word_3))
                   (bvadd (bvmul #x00000006 ((_ extract 31 0) abi_word_0))
                          ((_ extract 31 0) abi_word_1)))))
(let ((a!2 (bvor (ite (= ((_ extract 31 0) abi_word_4) #x00000000)
                      #xffffffffffffffff
                      #xfffffffffffffffe)
                 a!1))
      (a!9 (= (bvnot (bvor (ite a!7 #xfffffffffffffffe #xffffffffffffffff)
                           (ite a!8 #xfffffffffffffffe #xffffffffffffffff)))
              #x0000000000000000))
      (a!30 (ite (or (not a!29) (= ((_ extract 31 0) abi_word_4) #x000f4240))
                 #xfffffffffffffffe
                 #xffffffffffffffff))
      (a!34 (= (bvnot (bvor (ite a!32 #xfffffffffffffffe #xffffffffffffffff)
                            (ite a!33 #xfffffffffffffffe #xffffffffffffffff)))
               #x0000000000000000))
      (a!36 (or (not (= ((_ extract 63 32) a!35) #x00000000))
                (= ((_ extract 31 0) abi_word_4)
                   (bvadd #xffffffff ((_ extract 31 0) abi_word_0)))))
      (a!39 (or (not (= ((_ extract 63 32) a!38) #x00000000))
                (= ((_ extract 31 0) abi_word_4)
                   (bvadd #xffffffff ((_ extract 31 0) abi_word_2)))))
      (a!45 (bvor (ite (or (not a!41) a!42)
                       #xfffffffffffffffe
                       #xffffffffffffffff)
                  (ite (or (not a!43) a!44)
                       #xfffffffffffffffe
                       #xffffffffffffffff)))
      (a!47 (or (not (= a!46 #x00000000))
                (bvule ((_ extract 31 0) abi_word_0)
                       (bvmul #x00000002 ((_ extract 31 0) abi_word_0)))))
      (a!48 (or (not (= a!46 #x00000000))
                (= (bvmul #x00000002 ((_ extract 31 0) abi_word_0)) #xffffffff)))
      (a!51 (or (not (= ((_ extract 63 32) a!50) #x00000000))
                (bvule (bvmul #x00000002 ((_ extract 31 0) abi_word_0))
                       (bvmul #x00000003 ((_ extract 31 0) abi_word_0)))))
      (a!52 (or (not (= ((_ extract 63 32) a!50) #x00000000))
                (= ((_ extract 31 0) abi_word_0) #x55555555)))
      (a!54 (= (concat #x00000000
                       (bvmul #x00000002 ((_ extract 31 0) abi_word_0)))
               a!53))
      (a!56 (or (not (= ((_ extract 63 32) a!55) #x00000000))
                (bvule (bvmul #x00000003 ((_ extract 31 0) abi_word_0))
                       (bvmul #x00000006 ((_ extract 31 0) abi_word_0)))))
      (a!57 (or (not (= ((_ extract 63 32) a!55) #x00000000))
                (= (bvmul #x00000006 ((_ extract 31 0) abi_word_0)) #xffffffff)))
      (a!60 (or (not (= ((_ extract 63 32) a!59) #x00000000)) a!17))
      (a!62 (or (not (= ((_ extract 63 32) a!59) #x00000000)) a!61))
      (a!64 (= (concat #x00000000
                       (bvmul #x00000006 ((_ extract 31 0) abi_word_0)))
               a!63))
      (a!66 (or (not (= a!65 #x00000000))
                (bvule ((_ extract 31 0) abi_word_2)
                       (bvmul #x00000002 ((_ extract 31 0) abi_word_2)))))
      (a!67 (or (not (= a!65 #x00000000))
                (= (bvmul #x00000002 ((_ extract 31 0) abi_word_2)) #xffffffff)))
      (a!70 (or (not (= ((_ extract 63 32) a!69) #x00000000))
                (bvule (bvmul #x00000002 ((_ extract 31 0) abi_word_2))
                       (bvmul #x00000003 ((_ extract 31 0) abi_word_2)))))
      (a!71 (or (not (= ((_ extract 63 32) a!69) #x00000000))
                (= ((_ extract 31 0) abi_word_2) #x55555555)))
      (a!73 (= (concat #x00000000
                       (bvmul #x00000002 ((_ extract 31 0) abi_word_2)))
               a!72))
      (a!75 (or (not (= ((_ extract 63 32) a!74) #x00000000))
                (bvule (bvmul #x00000003 ((_ extract 31 0) abi_word_2))
                       (bvmul #x00000006 ((_ extract 31 0) abi_word_2)))))
      (a!76 (or (not (= ((_ extract 63 32) a!74) #x00000000))
                (= (bvmul #x00000006 ((_ extract 31 0) abi_word_2)) #xffffffff)))
      (a!79 (or (not (= ((_ extract 63 32) a!78) #x00000000)) a!25))
      (a!81 (or (not (= ((_ extract 63 32) a!78) #x00000000)) a!80))
      (a!83 (= (concat #x00000000
                       (bvmul #x00000006 ((_ extract 31 0) abi_word_2)))
               a!82))
      (a!85 (bvor (ite a!84 #xffffffffffffffff #xfffffffffffffffe)
                  (ite (= ((_ extract 31 0) abi_word_5) #x00000007)
                       #xfffffffffffffffe
                       #xffffffffffffffff))))
(let ((a!4 (and (not (= (bvnot a!2) #x0000000000000000))
                (= (bvnot a!3) #x0000000000000000)))
      (a!5 (and (not (= (bvnot a!2) #x0000000000000000))
                (not (= (bvnot a!3) #x0000000000000000))
                (not (bvule ((_ extract 31 0) abi_word_0)
                            ((_ extract 31 0) abi_word_4)))))
      (a!6 (and (not (= (bvnot a!2) #x0000000000000000))
                (not (= (bvnot a!3) #x0000000000000000))
                (bvule ((_ extract 31 0) abi_word_0)
                       ((_ extract 31 0) abi_word_4))
                (not (bvule ((_ extract 31 0) abi_word_2)
                            ((_ extract 31 0) abi_word_4)))))
      (a!10 (and (not (= (bvnot a!2) #x0000000000000000))
                 (not (= (bvnot a!3) #x0000000000000000))
                 (bvule ((_ extract 31 0) abi_word_0)
                        ((_ extract 31 0) abi_word_4))
                 (bvule ((_ extract 31 0) abi_word_2)
                        ((_ extract 31 0) abi_word_4))
                 a!9))
      (a!12 (and (not (= (bvnot a!2) #x0000000000000000))
                 (not (= (bvnot a!3) #x0000000000000000))
                 (bvule ((_ extract 31 0) abi_word_0)
                        ((_ extract 31 0) abi_word_4))
                 (bvule ((_ extract 31 0) abi_word_2)
                        ((_ extract 31 0) abi_word_4))
                 (not a!9)
                 a!11))
      (a!14 (and (not (= (bvnot a!2) #x0000000000000000))
                 (not (= (bvnot a!3) #x0000000000000000))
                 (bvule ((_ extract 31 0) abi_word_0)
                        ((_ extract 31 0) abi_word_4))
                 (bvule ((_ extract 31 0) abi_word_2)
                        ((_ extract 31 0) abi_word_4))
                 (not a!9)
                 (bvule ((_ extract 31 0) abi_word_0)
                        (bvmul #x00000002 ((_ extract 31 0) abi_word_0)))
                 a!13))
      (a!16 (and (not (= (bvnot a!2) #x0000000000000000))
                 (not (= (bvnot a!3) #x0000000000000000))
                 (bvule ((_ extract 31 0) abi_word_0)
                        ((_ extract 31 0) abi_word_4))
                 (bvule ((_ extract 31 0) abi_word_2)
                        ((_ extract 31 0) abi_word_4))
                 (not a!9)
                 (bvule ((_ extract 31 0) abi_word_0)
                        (bvmul #x00000002 ((_ extract 31 0) abi_word_0)))
                 (bvule (bvmul #x00000002 ((_ extract 31 0) abi_word_0))
                        (bvmul #x00000003 ((_ extract 31 0) abi_word_0)))
                 a!15))
      (a!18 (and (not (= (bvnot a!2) #x0000000000000000))
                 (not (= (bvnot a!3) #x0000000000000000))
                 (bvule ((_ extract 31 0) abi_word_0)
                        ((_ extract 31 0) abi_word_4))
                 (bvule ((_ extract 31 0) abi_word_2)
                        ((_ extract 31 0) abi_word_4))
                 (not a!9)
                 (bvule ((_ extract 31 0) abi_word_0)
                        (bvmul #x00000002 ((_ extract 31 0) abi_word_0)))
                 (bvule (bvmul #x00000002 ((_ extract 31 0) abi_word_0))
                        (bvmul #x00000003 ((_ extract 31 0) abi_word_0)))
                 (bvule (bvmul #x00000003 ((_ extract 31 0) abi_word_0))
                        (bvmul #x00000006 ((_ extract 31 0) abi_word_0)))
                 (not a!17)))
      (a!20 (and (not (= (bvnot a!2) #x0000000000000000))
                 (not (= (bvnot a!3) #x0000000000000000))
                 (bvule ((_ extract 31 0) abi_word_0)
                        ((_ extract 31 0) abi_word_4))
                 (bvule ((_ extract 31 0) abi_word_2)
                        ((_ extract 31 0) abi_word_4))
                 (not a!9)
                 (bvule ((_ extract 31 0) abi_word_0)
                        (bvmul #x00000002 ((_ extract 31 0) abi_word_0)))
                 (bvule (bvmul #x00000002 ((_ extract 31 0) abi_word_0))
                        (bvmul #x00000003 ((_ extract 31 0) abi_word_0)))
                 (bvule (bvmul #x00000003 ((_ extract 31 0) abi_word_0))
                        (bvmul #x00000006 ((_ extract 31 0) abi_word_0)))
                 a!17
                 a!19))
      (a!22 (and (not (= (bvnot a!2) #x0000000000000000))
                 (not (= (bvnot a!3) #x0000000000000000))
                 (bvule ((_ extract 31 0) abi_word_0)
                        ((_ extract 31 0) abi_word_4))
                 (bvule ((_ extract 31 0) abi_word_2)
                        ((_ extract 31 0) abi_word_4))
                 (not a!9)
                 (bvule ((_ extract 31 0) abi_word_0)
                        (bvmul #x00000002 ((_ extract 31 0) abi_word_0)))
                 (bvule (bvmul #x00000002 ((_ extract 31 0) abi_word_0))
                        (bvmul #x00000003 ((_ extract 31 0) abi_word_0)))
                 (bvule (bvmul #x00000003 ((_ extract 31 0) abi_word_0))
                        (bvmul #x00000006 ((_ extract 31 0) abi_word_0)))
                 a!17
                 (bvule ((_ extract 31 0) abi_word_2)
                        (bvmul #x00000002 ((_ extract 31 0) abi_word_2)))
                 a!21))
      (a!24 (and (not (= (bvnot a!2) #x0000000000000000))
                 (not (= (bvnot a!3) #x0000000000000000))
                 (bvule ((_ extract 31 0) abi_word_0)
                        ((_ extract 31 0) abi_word_4))
                 (bvule ((_ extract 31 0) abi_word_2)
                        ((_ extract 31 0) abi_word_4))
                 (not a!9)
                 (bvule ((_ extract 31 0) abi_word_0)
                        (bvmul #x00000002 ((_ extract 31 0) abi_word_0)))
                 (bvule (bvmul #x00000002 ((_ extract 31 0) abi_word_0))
                        (bvmul #x00000003 ((_ extract 31 0) abi_word_0)))
                 (bvule (bvmul #x00000003 ((_ extract 31 0) abi_word_0))
                        (bvmul #x00000006 ((_ extract 31 0) abi_word_0)))
                 a!17
                 (bvule ((_ extract 31 0) abi_word_2)
                        (bvmul #x00000002 ((_ extract 31 0) abi_word_2)))
                 (bvule (bvmul #x00000002 ((_ extract 31 0) abi_word_2))
                        (bvmul #x00000003 ((_ extract 31 0) abi_word_2)))
                 a!23))
      (a!26 (and (not (= (bvnot a!2) #x0000000000000000))
                 (not (= (bvnot a!3) #x0000000000000000))
                 (bvule ((_ extract 31 0) abi_word_0)
                        ((_ extract 31 0) abi_word_4))
                 (bvule ((_ extract 31 0) abi_word_2)
                        ((_ extract 31 0) abi_word_4))
                 (not a!9)
                 (bvule ((_ extract 31 0) abi_word_0)
                        (bvmul #x00000002 ((_ extract 31 0) abi_word_0)))
                 (bvule (bvmul #x00000002 ((_ extract 31 0) abi_word_0))
                        (bvmul #x00000003 ((_ extract 31 0) abi_word_0)))
                 (bvule (bvmul #x00000003 ((_ extract 31 0) abi_word_0))
                        (bvmul #x00000006 ((_ extract 31 0) abi_word_0)))
                 a!17
                 (bvule ((_ extract 31 0) abi_word_2)
                        (bvmul #x00000002 ((_ extract 31 0) abi_word_2)))
                 (bvule (bvmul #x00000002 ((_ extract 31 0) abi_word_2))
                        (bvmul #x00000003 ((_ extract 31 0) abi_word_2)))
                 (bvule (bvmul #x00000003 ((_ extract 31 0) abi_word_2))
                        (bvmul #x00000006 ((_ extract 31 0) abi_word_2)))
                 (not a!25)))
      (a!27 (and (not (= (bvnot a!2) #x0000000000000000))
                 (not (= (bvnot a!3) #x0000000000000000))
                 (bvule ((_ extract 31 0) abi_word_0)
                        ((_ extract 31 0) abi_word_4))
                 (bvule ((_ extract 31 0) abi_word_2)
                        ((_ extract 31 0) abi_word_4))
                 (not a!9)
                 (bvule ((_ extract 31 0) abi_word_0)
                        (bvmul #x00000002 ((_ extract 31 0) abi_word_0)))
                 (bvule (bvmul #x00000002 ((_ extract 31 0) abi_word_0))
                        (bvmul #x00000003 ((_ extract 31 0) abi_word_0)))
                 (bvule (bvmul #x00000003 ((_ extract 31 0) abi_word_0))
                        (bvmul #x00000006 ((_ extract 31 0) abi_word_0)))
                 a!17
                 (bvule ((_ extract 31 0) abi_word_2)
                        (bvmul #x00000002 ((_ extract 31 0) abi_word_2)))
                 (bvule (bvmul #x00000002 ((_ extract 31 0) abi_word_2))
                        (bvmul #x00000003 ((_ extract 31 0) abi_word_2)))
                 (bvule (bvmul #x00000003 ((_ extract 31 0) abi_word_2))
                        (bvmul #x00000006 ((_ extract 31 0) abi_word_2)))
                 a!25))
      (a!31 (bvor (ite (= ((_ extract 31 0) abi_word_4) #x00000000)
                       #xffffffffffffffff
                       #xfffffffffffffffe)
                  a!30))
      (a!58 (not (and a!57 (not (= a!55 #x00000000ffffffff)))))
      (a!77 (not (and a!76 (not (= a!74 #x00000000ffffffff))))))
(let ((a!28 (not (or (= (bvnot a!2) #x0000000000000000)
                     a!4
                     a!5
                     a!6
                     a!10
                     a!12
                     a!14
                     a!16
                     a!18
                     a!20
                     a!22
                     a!24
                     a!26
                     a!27)))
      (a!86 (and (not (= (bvnot a!31) #x0000000000000000))
                 (not a!34)
                 (bvule ((_ extract 31 0) abi_word_0)
                        ((_ extract 31 0) abi_word_4))
                 (not (and a!36 (not a!37)))
                 (bvule ((_ extract 31 0) abi_word_2)
                        ((_ extract 31 0) abi_word_4))
                 (not (and a!39 (not a!40)))
                 (not (= (bvnot a!45) #x0000000000000000))
                 a!47
                 (not (and a!48 (not a!49)))
                 a!51
                 (not (and a!52 (not a!54)))
                 a!56
                 a!58
                 a!60
                 (not (and a!62 (not a!64)))
                 a!66
                 (not (and a!67 (not a!68)))
                 a!70
                 (not (and a!71 (not a!73)))
                 a!75
                 a!77
                 a!79
                 (not (and a!81 (not a!83)))
                 (= (bvnot a!85) #x0000000000000000)))
      (a!87 (and (not (= (bvnot a!31) #x0000000000000000))
                 (not a!34)
                 (bvule ((_ extract 31 0) abi_word_0)
                        ((_ extract 31 0) abi_word_4))
                 (not (and a!36 (not a!37)))
                 (bvule ((_ extract 31 0) abi_word_2)
                        ((_ extract 31 0) abi_word_4))
                 (not (and a!39 (not a!40)))
                 (not (= (bvnot a!45) #x0000000000000000))
                 a!47
                 (not (and a!48 (not a!49)))
                 a!51
                 (not (and a!52 (not a!54)))
                 a!56
                 a!58
                 a!60
                 (not (and a!62 (not a!64)))
                 a!66
                 (not (and a!67 (not a!68)))
                 a!70
                 (not (and a!71 (not a!73)))
                 a!75
                 a!77
                 a!79
                 (not (and a!81 (not a!83)))
                 (not (= (bvnot a!85) #x0000000000000000))))
      (a!88 (and (not (= (bvnot a!31) #x0000000000000000))
                 (not a!34)
                 (bvule ((_ extract 31 0) abi_word_0)
                        ((_ extract 31 0) abi_word_4))
                 (not (and a!36 (not a!37)))
                 (bvule ((_ extract 31 0) abi_word_2)
                        ((_ extract 31 0) abi_word_4))
                 (not (and a!39 (not a!40)))
                 (not (= (bvnot a!45) #x0000000000000000))
                 a!47
                 (not (and a!48 (not a!49)))
                 a!51
                 (not (and a!52 (not a!54)))
                 a!56
                 a!58
                 a!60
                 (not (and a!62 (not a!64)))
                 a!66
                 (not (and a!67 (not a!68)))
                 a!70
                 (not (and a!71 (not a!73)))
                 a!75
                 a!77
                 a!79
                 a!81
                 (not a!83)))
      (a!89 (and (not (= (bvnot a!31) #x0000000000000000))
                 (not a!34)
                 (bvule ((_ extract 31 0) abi_word_0)
                        ((_ extract 31 0) abi_word_4))
                 (not (and a!36 (not a!37)))
                 (bvule ((_ extract 31 0) abi_word_2)
                        ((_ extract 31 0) abi_word_4))
                 (not (and a!39 (not a!40)))
                 (not (= (bvnot a!45) #x0000000000000000))
                 a!47
                 (not (and a!48 (not a!49)))
                 a!51
                 (not (and a!52 (not a!54)))
                 a!56
                 a!58
                 a!60
                 (not (and a!62 (not a!64)))
                 a!66
                 (not (and a!67 (not a!68)))
                 a!70
                 (not (and a!71 (not a!73)))
                 a!75
                 a!77
                 (not a!79)))
      (a!90 (and (not (= (bvnot a!31) #x0000000000000000))
                 (not a!34)
                 (bvule ((_ extract 31 0) abi_word_0)
                        ((_ extract 31 0) abi_word_4))
                 (not (and a!36 (not a!37)))
                 (bvule ((_ extract 31 0) abi_word_2)
                        ((_ extract 31 0) abi_word_4))
                 (not (and a!39 (not a!40)))
                 (not (= (bvnot a!45) #x0000000000000000))
                 a!47
                 (not (and a!48 (not a!49)))
                 a!51
                 (not (and a!52 (not a!54)))
                 a!56
                 a!58
                 a!60
                 (not (and a!62 (not a!64)))
                 a!66
                 (not (and a!67 (not a!68)))
                 a!70
                 (not (and a!71 (not a!73)))
                 a!75
                 a!76
                 (not (= a!74 #x00000000ffffffff))))
      (a!91 (and (not (= (bvnot a!31) #x0000000000000000))
                 (not a!34)
                 (bvule ((_ extract 31 0) abi_word_0)
                        ((_ extract 31 0) abi_word_4))
                 (not (and a!36 (not a!37)))
                 (bvule ((_ extract 31 0) abi_word_2)
                        ((_ extract 31 0) abi_word_4))
                 (not (and a!39 (not a!40)))
                 (not (= (bvnot a!45) #x0000000000000000))
                 a!47
                 (not (and a!48 (not a!49)))
                 a!51
                 (not (and a!52 (not a!54)))
                 a!56
                 a!58
                 a!60
                 (not (and a!62 (not a!64)))
                 a!66
                 (not (and a!67 (not a!68)))
                 a!70
                 (not (and a!71 (not a!73)))
                 (not a!75)))
      (a!92 (and (not (= (bvnot a!31) #x0000000000000000))
                 (not a!34)
                 (bvule ((_ extract 31 0) abi_word_0)
                        ((_ extract 31 0) abi_word_4))
                 (not (and a!36 (not a!37)))
                 (bvule ((_ extract 31 0) abi_word_2)
                        ((_ extract 31 0) abi_word_4))
                 (not (and a!39 (not a!40)))
                 (not (= (bvnot a!45) #x0000000000000000))
                 a!47
                 (not (and a!48 (not a!49)))
                 a!51
                 (not (and a!52 (not a!54)))
                 a!56
                 a!58
                 a!60
                 (not (and a!62 (not a!64)))
                 a!66
                 (not (and a!67 (not a!68)))
                 a!70
                 a!71
                 (not a!73)))
      (a!93 (and (not (= (bvnot a!31) #x0000000000000000))
                 (not a!34)
                 (bvule ((_ extract 31 0) abi_word_0)
                        ((_ extract 31 0) abi_word_4))
                 (not (and a!36 (not a!37)))
                 (bvule ((_ extract 31 0) abi_word_2)
                        ((_ extract 31 0) abi_word_4))
                 (not (and a!39 (not a!40)))
                 (not (= (bvnot a!45) #x0000000000000000))
                 a!47
                 (not (and a!48 (not a!49)))
                 a!51
                 (not (and a!52 (not a!54)))
                 a!56
                 a!58
                 a!60
                 (not (and a!62 (not a!64)))
                 a!66
                 (not (and a!67 (not a!68)))
                 (not a!70)))
      (a!94 (and (not (= (bvnot a!31) #x0000000000000000))
                 (not a!34)
                 (bvule ((_ extract 31 0) abi_word_0)
                        ((_ extract 31 0) abi_word_4))
                 (not (and a!36 (not a!37)))
                 (bvule ((_ extract 31 0) abi_word_2)
                        ((_ extract 31 0) abi_word_4))
                 (not (and a!39 (not a!40)))
                 (not (= (bvnot a!45) #x0000000000000000))
                 a!47
                 (not (and a!48 (not a!49)))
                 a!51
                 (not (and a!52 (not a!54)))
                 a!56
                 a!58
                 a!60
                 (not (and a!62 (not a!64)))
                 a!66
                 a!67
                 (not a!68)))
      (a!95 (and (not (= (bvnot a!31) #x0000000000000000))
                 (not a!34)
                 (bvule ((_ extract 31 0) abi_word_0)
                        ((_ extract 31 0) abi_word_4))
                 (not (and a!36 (not a!37)))
                 (bvule ((_ extract 31 0) abi_word_2)
                        ((_ extract 31 0) abi_word_4))
                 (not (and a!39 (not a!40)))
                 (not (= (bvnot a!45) #x0000000000000000))
                 a!47
                 (not (and a!48 (not a!49)))
                 a!51
                 (not (and a!52 (not a!54)))
                 a!56
                 a!58
                 a!60
                 (not (and a!62 (not a!64)))
                 (not a!66)))
      (a!96 (and (not (= (bvnot a!31) #x0000000000000000))
                 (not a!34)
                 (bvule ((_ extract 31 0) abi_word_0)
                        ((_ extract 31 0) abi_word_4))
                 (not (and a!36 (not a!37)))
                 (bvule ((_ extract 31 0) abi_word_2)
                        ((_ extract 31 0) abi_word_4))
                 (not (and a!39 (not a!40)))
                 (not (= (bvnot a!45) #x0000000000000000))
                 a!47
                 (not (and a!48 (not a!49)))
                 a!51
                 (not (and a!52 (not a!54)))
                 a!56
                 a!58
                 a!60
                 a!62
                 (not a!64)))
      (a!97 (and (not (= (bvnot a!31) #x0000000000000000))
                 (not a!34)
                 (bvule ((_ extract 31 0) abi_word_0)
                        ((_ extract 31 0) abi_word_4))
                 (not (and a!36 (not a!37)))
                 (bvule ((_ extract 31 0) abi_word_2)
                        ((_ extract 31 0) abi_word_4))
                 (not (and a!39 (not a!40)))
                 (not (= (bvnot a!45) #x0000000000000000))
                 a!47
                 (not (and a!48 (not a!49)))
                 a!51
                 (not (and a!52 (not a!54)))
                 a!56
                 a!58
                 (not a!60)))
      (a!98 (and (not (= (bvnot a!31) #x0000000000000000))
                 (not a!34)
                 (bvule ((_ extract 31 0) abi_word_0)
                        ((_ extract 31 0) abi_word_4))
                 (not (and a!36 (not a!37)))
                 (bvule ((_ extract 31 0) abi_word_2)
                        ((_ extract 31 0) abi_word_4))
                 (not (and a!39 (not a!40)))
                 (not (= (bvnot a!45) #x0000000000000000))
                 a!47
                 (not (and a!48 (not a!49)))
                 a!51
                 (not (and a!52 (not a!54)))
                 a!56
                 a!57
                 (not (= a!55 #x00000000ffffffff))))
      (a!99 (and (not (= (bvnot a!31) #x0000000000000000))
                 (not a!34)
                 (bvule ((_ extract 31 0) abi_word_0)
                        ((_ extract 31 0) abi_word_4))
                 (not (and a!36 (not a!37)))
                 (bvule ((_ extract 31 0) abi_word_2)
                        ((_ extract 31 0) abi_word_4))
                 (not (and a!39 (not a!40)))
                 (not (= (bvnot a!45) #x0000000000000000))
                 a!47
                 (not (and a!48 (not a!49)))
                 a!51
                 (not (and a!52 (not a!54)))
                 (not a!56)))
      (a!100 (and (not (= (bvnot a!31) #x0000000000000000))
                  (not a!34)
                  (bvule ((_ extract 31 0) abi_word_0)
                         ((_ extract 31 0) abi_word_4))
                  (not (and a!36 (not a!37)))
                  (bvule ((_ extract 31 0) abi_word_2)
                         ((_ extract 31 0) abi_word_4))
                  (not (and a!39 (not a!40)))
                  (not (= (bvnot a!45) #x0000000000000000))
                  a!47
                  (not (and a!48 (not a!49)))
                  a!51
                  a!52
                  (not a!54)))
      (a!101 (and (not (= (bvnot a!31) #x0000000000000000))
                  (not a!34)
                  (bvule ((_ extract 31 0) abi_word_0)
                         ((_ extract 31 0) abi_word_4))
                  (not (and a!36 (not a!37)))
                  (bvule ((_ extract 31 0) abi_word_2)
                         ((_ extract 31 0) abi_word_4))
                  (not (and a!39 (not a!40)))
                  (not (= (bvnot a!45) #x0000000000000000))
                  a!47
                  (not (and a!48 (not a!49)))
                  (not a!51)))
      (a!102 (and (not (= (bvnot a!31) #x0000000000000000))
                  (not a!34)
                  (bvule ((_ extract 31 0) abi_word_0)
                         ((_ extract 31 0) abi_word_4))
                  (not (and a!36 (not a!37)))
                  (bvule ((_ extract 31 0) abi_word_2)
                         ((_ extract 31 0) abi_word_4))
                  (not (and a!39 (not a!40)))
                  (not (= (bvnot a!45) #x0000000000000000))
                  a!47
                  a!48
                  (not a!49)))
      (a!103 (and (not (= (bvnot a!31) #x0000000000000000))
                  (not a!34)
                  (bvule ((_ extract 31 0) abi_word_0)
                         ((_ extract 31 0) abi_word_4))
                  (not (and a!36 (not a!37)))
                  (bvule ((_ extract 31 0) abi_word_2)
                         ((_ extract 31 0) abi_word_4))
                  (not (and a!39 (not a!40)))
                  (not (= (bvnot a!45) #x0000000000000000))
                  (not a!47)))
      (a!104 (and (not (= (bvnot a!31) #x0000000000000000))
                  (not a!34)
                  (bvule ((_ extract 31 0) abi_word_0)
                         ((_ extract 31 0) abi_word_4))
                  (not (and a!36 (not a!37)))
                  (bvule ((_ extract 31 0) abi_word_2)
                         ((_ extract 31 0) abi_word_4))
                  (not (and a!39 (not a!40)))
                  (= (bvnot a!45) #x0000000000000000)))
      (a!105 (and (not (= (bvnot a!31) #x0000000000000000))
                  (not a!34)
                  (bvule ((_ extract 31 0) abi_word_0)
                         ((_ extract 31 0) abi_word_4))
                  (not (and a!36 (not a!37)))
                  (bvule ((_ extract 31 0) abi_word_2)
                         ((_ extract 31 0) abi_word_4))
                  a!39
                  (not a!40)))
      (a!106 (and (not (= (bvnot a!31) #x0000000000000000))
                  (not a!34)
                  (bvule ((_ extract 31 0) abi_word_0)
                         ((_ extract 31 0) abi_word_4))
                  (not (and a!36 (not a!37)))
                  (not (bvule ((_ extract 31 0) abi_word_2)
                              ((_ extract 31 0) abi_word_4)))))
      (a!107 (and (not (= (bvnot a!31) #x0000000000000000))
                  (not a!34)
                  (bvule ((_ extract 31 0) abi_word_0)
                         ((_ extract 31 0) abi_word_4))
                  a!36
                  (not a!37)))
      (a!108 (and (not (= (bvnot a!31) #x0000000000000000))
                  (not a!34)
                  (not (bvule ((_ extract 31 0) abi_word_0)
                              ((_ extract 31 0) abi_word_4)))))
      (a!109 (and (not (= (bvnot a!31) #x0000000000000000)) a!34)))
(let ((a!110 (not (or a!86
                      a!87
                      a!88
                      a!89
                      a!90
                      a!91
                      a!92
                      a!93
                      a!94
                      a!95
                      a!96
                      a!97
                      a!98
                      a!99
                      a!100
                      a!101
                      a!102
                      a!103
                      a!104
                      a!105
                      a!106
                      a!107
                      a!108
                      a!109
                      (= (bvnot a!31) #x0000000000000000)))))
  (or a!28 a!110)))))))

(check-sat)
