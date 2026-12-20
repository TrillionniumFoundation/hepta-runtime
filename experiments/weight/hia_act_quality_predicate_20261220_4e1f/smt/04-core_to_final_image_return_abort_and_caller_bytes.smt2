(declare-fun initial_rsp () (_ BitVec 64))
(declare-fun initial_caller_bytes () (Array (_ BitVec 64) (_ BitVec 8)))
(declare-fun abi_word_5 () (_ BitVec 64))
(declare-fun abi_word_1 () (_ BitVec 64))
(declare-fun abi_word_0 () (_ BitVec 64))
(declare-fun abi_word_3 () (_ BitVec 64))
(declare-fun abi_word_2 () (_ BitVec 64))
(declare-fun abi_word_4 () (_ BitVec 64))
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
      (a!6 (bvule ((_ extract 31 0) abi_word_1)
                  (bvadd ((_ extract 31 0) abi_word_4)
                         (bvmul #xffffffff ((_ extract 31 0) abi_word_0)))))
      (a!7 (bvule ((_ extract 31 0) abi_word_3)
                  (bvadd ((_ extract 31 0) abi_word_4)
                         (bvmul #xffffffff ((_ extract 31 0) abi_word_2)))))
      (a!9 (not (bvule ((_ extract 31 0) abi_word_0)
                       (bvmul #x00000002 ((_ extract 31 0) abi_word_0)))))
      (a!11 (not (bvule (bvmul #x00000002 ((_ extract 31 0) abi_word_0))
                        (bvmul #x00000003 ((_ extract 31 0) abi_word_0)))))
      (a!13 (not (bvule (bvmul #x00000003 ((_ extract 31 0) abi_word_0))
                        (bvmul #x00000006 ((_ extract 31 0) abi_word_0)))))
      (a!15 (bvule (bvmul #x00000006 ((_ extract 31 0) abi_word_0))
                   (bvadd (bvmul #x00000006 ((_ extract 31 0) abi_word_0))
                          ((_ extract 31 0) abi_word_1))))
      (a!17 (not (bvule ((_ extract 31 0) abi_word_2)
                        (bvmul #x00000002 ((_ extract 31 0) abi_word_2)))))
      (a!19 (not (bvule (bvmul #x00000002 ((_ extract 31 0) abi_word_2))
                        (bvmul #x00000003 ((_ extract 31 0) abi_word_2)))))
      (a!21 (not (bvule (bvmul #x00000003 ((_ extract 31 0) abi_word_2))
                        (bvmul #x00000006 ((_ extract 31 0) abi_word_2)))))
      (a!23 (bvule (bvmul #x00000006 ((_ extract 31 0) abi_word_2))
                   (bvadd (bvmul #x00000006 ((_ extract 31 0) abi_word_2))
                          ((_ extract 31 0) abi_word_3))))
      (a!26 (or (not (= ((_ extract 31 20) abi_word_4) #x000))
                (bvule #xf4240 ((_ extract 19 0) abi_word_4))))
      (a!29 (or (not (bvule ((_ extract 31 0) abi_word_4)
                            ((_ extract 31 0) abi_word_0)))
                (= ((_ extract 31 0) abi_word_0) ((_ extract 31 0) abi_word_4))))
      (a!30 (or (not (bvule ((_ extract 31 0) abi_word_4)
                            ((_ extract 31 0) abi_word_2)))
                (= ((_ extract 31 0) abi_word_2) ((_ extract 31 0) abi_word_4))))
      (a!32 (bvadd (concat #x00000000 ((_ extract 31 0) abi_word_4))
                   (bvmul #xffffffffffffffff
                          (concat #x00000000 ((_ extract 31 0) abi_word_0)))))
      (a!34 (= (concat #x00000000 ((_ extract 31 0) abi_word_4))
               (bvadd #x00000000ffffffff
                      (concat #x00000000 ((_ extract 31 0) abi_word_0)))))
      (a!35 (bvadd (concat #x00000000 ((_ extract 31 0) abi_word_4))
                   (bvmul #xffffffffffffffff
                          (concat #x00000000 ((_ extract 31 0) abi_word_2)))))
      (a!37 (= (concat #x00000000 ((_ extract 31 0) abi_word_4))
               (bvadd #x00000000ffffffff
                      (concat #x00000000 ((_ extract 31 0) abi_word_2)))))
      (a!38 (bvule (bvadd ((_ extract 31 0) abi_word_4)
                          (bvmul #xffffffff ((_ extract 31 0) abi_word_0)))
                   ((_ extract 31 0) abi_word_1)))
      (a!39 (= ((_ extract 31 0) abi_word_1)
               (bvadd ((_ extract 31 0) abi_word_4)
                      (bvmul #xffffffff ((_ extract 31 0) abi_word_0)))))
      (a!40 (bvule (bvadd ((_ extract 31 0) abi_word_4)
                          (bvmul #xffffffff ((_ extract 31 0) abi_word_2)))
                   ((_ extract 31 0) abi_word_3)))
      (a!41 (= ((_ extract 31 0) abi_word_3)
               (bvadd ((_ extract 31 0) abi_word_4)
                      (bvmul #xffffffff ((_ extract 31 0) abi_word_2)))))
      (a!43 ((_ extract 63 32)
              (bvmul #x0000000000000002
                     (concat #x00000000 ((_ extract 31 0) abi_word_0)))))
      (a!46 (= (bvmul #x0000000000000002
                      (concat #x00000000 ((_ extract 31 0) abi_word_0)))
               #x00000000ffffffff))
      (a!47 (bvadd (concat #x00000000
                           (bvmul #x00000002 ((_ extract 31 0) abi_word_0)))
                   (concat #x00000000 ((_ extract 31 0) abi_word_0))))
      (a!50 (bvadd #x00000000ffffffff
                   (bvmul #xffffffffffffffff
                          (concat #x00000000 ((_ extract 31 0) abi_word_0)))))
      (a!52 (bvmul #x0000000000000002
                   (concat #x00000000
                           (bvmul #x00000003 ((_ extract 31 0) abi_word_0)))))
      (a!56 (bvadd (concat #x00000000
                           (bvmul #x00000006 ((_ extract 31 0) abi_word_0)))
                   (concat #x00000000 ((_ extract 31 0) abi_word_1))))
      (a!58 (= (bvmul #x00000006 ((_ extract 31 0) abi_word_0))
               (bvadd #xffffffff
                      (bvmul #xffffffff ((_ extract 31 0) abi_word_1)))))
      (a!60 (bvadd #x00000000ffffffff
                   (bvmul #xffffffffffffffff
                          (concat #x00000000 ((_ extract 31 0) abi_word_1)))))
      (a!62 ((_ extract 63 32)
              (bvmul #x0000000000000002
                     (concat #x00000000 ((_ extract 31 0) abi_word_2)))))
      (a!65 (= (bvmul #x0000000000000002
                      (concat #x00000000 ((_ extract 31 0) abi_word_2)))
               #x00000000ffffffff))
      (a!66 (bvadd (concat #x00000000
                           (bvmul #x00000002 ((_ extract 31 0) abi_word_2)))
                   (concat #x00000000 ((_ extract 31 0) abi_word_2))))
      (a!69 (bvadd #x00000000ffffffff
                   (bvmul #xffffffffffffffff
                          (concat #x00000000 ((_ extract 31 0) abi_word_2)))))
      (a!71 (bvmul #x0000000000000002
                   (concat #x00000000
                           (bvmul #x00000003 ((_ extract 31 0) abi_word_2)))))
      (a!75 (bvadd (concat #x00000000
                           (bvmul #x00000006 ((_ extract 31 0) abi_word_2)))
                   (concat #x00000000 ((_ extract 31 0) abi_word_3))))
      (a!77 (= (bvmul #x00000006 ((_ extract 31 0) abi_word_2))
               (bvadd #xffffffff
                      (bvmul #xffffffff ((_ extract 31 0) abi_word_3)))))
      (a!79 (bvadd #x00000000ffffffff
                   (bvmul #xffffffffffffffff
                          (concat #x00000000 ((_ extract 31 0) abi_word_3)))))
      (a!102 (bvule (bvadd (bvmul #x00000006 ((_ extract 31 0) abi_word_2))
                           ((_ extract 31 0) abi_word_3))
                    (bvadd (bvmul #x00000006 ((_ extract 31 0) abi_word_0))
                           ((_ extract 31 0) abi_word_1)))))
(let ((a!2 (bvor (ite (= ((_ extract 31 0) abi_word_4) #x00000000)
                      #xffffffffffffffff
                      #xfffffffffffffffe)
                 a!1))
      (a!8 (= (bvnot (bvor (ite a!6 #xfffffffffffffffe #xffffffffffffffff)
                           (ite a!7 #xfffffffffffffffe #xffffffffffffffff)))
              #x0000000000000000))
      (a!27 (ite (or (not a!26) (= ((_ extract 31 0) abi_word_4) #x000f4240))
                 #xfffffffffffffffe
                 #xffffffffffffffff))
      (a!31 (= (bvnot (bvor (ite a!29 #xfffffffffffffffe #xffffffffffffffff)
                            (ite a!30 #xfffffffffffffffe #xffffffffffffffff)))
               #x0000000000000000))
      (a!33 (or (not (= ((_ extract 63 32) a!32) #x00000000))
                (= ((_ extract 31 0) abi_word_4)
                   (bvadd #xffffffff ((_ extract 31 0) abi_word_0)))))
      (a!36 (or (not (= ((_ extract 63 32) a!35) #x00000000))
                (= ((_ extract 31 0) abi_word_4)
                   (bvadd #xffffffff ((_ extract 31 0) abi_word_2)))))
      (a!42 (bvor (ite (or (not a!38) a!39)
                       #xfffffffffffffffe
                       #xffffffffffffffff)
                  (ite (or (not a!40) a!41)
                       #xfffffffffffffffe
                       #xffffffffffffffff)))
      (a!44 (or (not (= a!43 #x00000000))
                (bvule ((_ extract 31 0) abi_word_0)
                       (bvmul #x00000002 ((_ extract 31 0) abi_word_0)))))
      (a!45 (or (not (= a!43 #x00000000))
                (= (bvmul #x00000002 ((_ extract 31 0) abi_word_0)) #xffffffff)))
      (a!48 (or (not (= ((_ extract 63 32) a!47) #x00000000))
                (bvule (bvmul #x00000002 ((_ extract 31 0) abi_word_0))
                       (bvmul #x00000003 ((_ extract 31 0) abi_word_0)))))
      (a!49 (or (not (= ((_ extract 63 32) a!47) #x00000000))
                (= ((_ extract 31 0) abi_word_0) #x55555555)))
      (a!51 (= (concat #x00000000
                       (bvmul #x00000002 ((_ extract 31 0) abi_word_0)))
               a!50))
      (a!53 (or (not (= ((_ extract 63 32) a!52) #x00000000))
                (bvule (bvmul #x00000003 ((_ extract 31 0) abi_word_0))
                       (bvmul #x00000006 ((_ extract 31 0) abi_word_0)))))
      (a!54 (or (not (= ((_ extract 63 32) a!52) #x00000000))
                (= (bvmul #x00000006 ((_ extract 31 0) abi_word_0)) #xffffffff)))
      (a!57 (or (not (= ((_ extract 63 32) a!56) #x00000000)) a!15))
      (a!59 (or (not (= ((_ extract 63 32) a!56) #x00000000)) a!58))
      (a!61 (= (concat #x00000000
                       (bvmul #x00000006 ((_ extract 31 0) abi_word_0)))
               a!60))
      (a!63 (or (not (= a!62 #x00000000))
                (bvule ((_ extract 31 0) abi_word_2)
                       (bvmul #x00000002 ((_ extract 31 0) abi_word_2)))))
      (a!64 (or (not (= a!62 #x00000000))
                (= (bvmul #x00000002 ((_ extract 31 0) abi_word_2)) #xffffffff)))
      (a!67 (or (not (= ((_ extract 63 32) a!66) #x00000000))
                (bvule (bvmul #x00000002 ((_ extract 31 0) abi_word_2))
                       (bvmul #x00000003 ((_ extract 31 0) abi_word_2)))))
      (a!68 (or (not (= ((_ extract 63 32) a!66) #x00000000))
                (= ((_ extract 31 0) abi_word_2) #x55555555)))
      (a!70 (= (concat #x00000000
                       (bvmul #x00000002 ((_ extract 31 0) abi_word_2)))
               a!69))
      (a!72 (or (not (= ((_ extract 63 32) a!71) #x00000000))
                (bvule (bvmul #x00000003 ((_ extract 31 0) abi_word_2))
                       (bvmul #x00000006 ((_ extract 31 0) abi_word_2)))))
      (a!73 (or (not (= ((_ extract 63 32) a!71) #x00000000))
                (= (bvmul #x00000006 ((_ extract 31 0) abi_word_2)) #xffffffff)))
      (a!76 (or (not (= ((_ extract 63 32) a!75) #x00000000)) a!23))
      (a!78 (or (not (= ((_ extract 63 32) a!75) #x00000000)) a!77))
      (a!80 (= (concat #x00000000
                       (bvmul #x00000006 ((_ extract 31 0) abi_word_2)))
               a!79))
      (a!103 (bvor (ite a!102 #xffffffffffffffff #xfffffffffffffffe)
                   (ite (= ((_ extract 31 0) abi_word_5) #x00000007)
                        #xfffffffffffffffe
                        #xffffffffffffffff))))
(let ((a!4 (and (not (= (bvnot a!2) #x0000000000000000))
                (not (= (bvnot a!3) #x0000000000000000))
                (not (bvule ((_ extract 31 0) abi_word_0)
                            ((_ extract 31 0) abi_word_4)))))
      (a!5 (and (not (= (bvnot a!2) #x0000000000000000))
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
                 (not a!8)
                 a!9))
      (a!12 (and (not (= (bvnot a!2) #x0000000000000000))
                 (not (= (bvnot a!3) #x0000000000000000))
                 (bvule ((_ extract 31 0) abi_word_0)
                        ((_ extract 31 0) abi_word_4))
                 (bvule ((_ extract 31 0) abi_word_2)
                        ((_ extract 31 0) abi_word_4))
                 (not a!8)
                 (bvule ((_ extract 31 0) abi_word_0)
                        (bvmul #x00000002 ((_ extract 31 0) abi_word_0)))
                 a!11))
      (a!14 (and (not (= (bvnot a!2) #x0000000000000000))
                 (not (= (bvnot a!3) #x0000000000000000))
                 (bvule ((_ extract 31 0) abi_word_0)
                        ((_ extract 31 0) abi_word_4))
                 (bvule ((_ extract 31 0) abi_word_2)
                        ((_ extract 31 0) abi_word_4))
                 (not a!8)
                 (bvule ((_ extract 31 0) abi_word_0)
                        (bvmul #x00000002 ((_ extract 31 0) abi_word_0)))
                 (bvule (bvmul #x00000002 ((_ extract 31 0) abi_word_0))
                        (bvmul #x00000003 ((_ extract 31 0) abi_word_0)))
                 a!13))
      (a!16 (and (not (= (bvnot a!2) #x0000000000000000))
                 (not (= (bvnot a!3) #x0000000000000000))
                 (bvule ((_ extract 31 0) abi_word_0)
                        ((_ extract 31 0) abi_word_4))
                 (bvule ((_ extract 31 0) abi_word_2)
                        ((_ extract 31 0) abi_word_4))
                 (not a!8)
                 (bvule ((_ extract 31 0) abi_word_0)
                        (bvmul #x00000002 ((_ extract 31 0) abi_word_0)))
                 (bvule (bvmul #x00000002 ((_ extract 31 0) abi_word_0))
                        (bvmul #x00000003 ((_ extract 31 0) abi_word_0)))
                 (bvule (bvmul #x00000003 ((_ extract 31 0) abi_word_0))
                        (bvmul #x00000006 ((_ extract 31 0) abi_word_0)))
                 (not a!15)))
      (a!18 (and (not (= (bvnot a!2) #x0000000000000000))
                 (not (= (bvnot a!3) #x0000000000000000))
                 (bvule ((_ extract 31 0) abi_word_0)
                        ((_ extract 31 0) abi_word_4))
                 (bvule ((_ extract 31 0) abi_word_2)
                        ((_ extract 31 0) abi_word_4))
                 (not a!8)
                 (bvule ((_ extract 31 0) abi_word_0)
                        (bvmul #x00000002 ((_ extract 31 0) abi_word_0)))
                 (bvule (bvmul #x00000002 ((_ extract 31 0) abi_word_0))
                        (bvmul #x00000003 ((_ extract 31 0) abi_word_0)))
                 (bvule (bvmul #x00000003 ((_ extract 31 0) abi_word_0))
                        (bvmul #x00000006 ((_ extract 31 0) abi_word_0)))
                 a!15
                 a!17))
      (a!20 (and (not (= (bvnot a!2) #x0000000000000000))
                 (not (= (bvnot a!3) #x0000000000000000))
                 (bvule ((_ extract 31 0) abi_word_0)
                        ((_ extract 31 0) abi_word_4))
                 (bvule ((_ extract 31 0) abi_word_2)
                        ((_ extract 31 0) abi_word_4))
                 (not a!8)
                 (bvule ((_ extract 31 0) abi_word_0)
                        (bvmul #x00000002 ((_ extract 31 0) abi_word_0)))
                 (bvule (bvmul #x00000002 ((_ extract 31 0) abi_word_0))
                        (bvmul #x00000003 ((_ extract 31 0) abi_word_0)))
                 (bvule (bvmul #x00000003 ((_ extract 31 0) abi_word_0))
                        (bvmul #x00000006 ((_ extract 31 0) abi_word_0)))
                 a!15
                 (bvule ((_ extract 31 0) abi_word_2)
                        (bvmul #x00000002 ((_ extract 31 0) abi_word_2)))
                 a!19))
      (a!22 (and (not (= (bvnot a!2) #x0000000000000000))
                 (not (= (bvnot a!3) #x0000000000000000))
                 (bvule ((_ extract 31 0) abi_word_0)
                        ((_ extract 31 0) abi_word_4))
                 (bvule ((_ extract 31 0) abi_word_2)
                        ((_ extract 31 0) abi_word_4))
                 (not a!8)
                 (bvule ((_ extract 31 0) abi_word_0)
                        (bvmul #x00000002 ((_ extract 31 0) abi_word_0)))
                 (bvule (bvmul #x00000002 ((_ extract 31 0) abi_word_0))
                        (bvmul #x00000003 ((_ extract 31 0) abi_word_0)))
                 (bvule (bvmul #x00000003 ((_ extract 31 0) abi_word_0))
                        (bvmul #x00000006 ((_ extract 31 0) abi_word_0)))
                 a!15
                 (bvule ((_ extract 31 0) abi_word_2)
                        (bvmul #x00000002 ((_ extract 31 0) abi_word_2)))
                 (bvule (bvmul #x00000002 ((_ extract 31 0) abi_word_2))
                        (bvmul #x00000003 ((_ extract 31 0) abi_word_2)))
                 a!21))
      (a!24 (and (not (= (bvnot a!2) #x0000000000000000))
                 (not (= (bvnot a!3) #x0000000000000000))
                 (bvule ((_ extract 31 0) abi_word_0)
                        ((_ extract 31 0) abi_word_4))
                 (bvule ((_ extract 31 0) abi_word_2)
                        ((_ extract 31 0) abi_word_4))
                 (not a!8)
                 (bvule ((_ extract 31 0) abi_word_0)
                        (bvmul #x00000002 ((_ extract 31 0) abi_word_0)))
                 (bvule (bvmul #x00000002 ((_ extract 31 0) abi_word_0))
                        (bvmul #x00000003 ((_ extract 31 0) abi_word_0)))
                 (bvule (bvmul #x00000003 ((_ extract 31 0) abi_word_0))
                        (bvmul #x00000006 ((_ extract 31 0) abi_word_0)))
                 a!15
                 (bvule ((_ extract 31 0) abi_word_2)
                        (bvmul #x00000002 ((_ extract 31 0) abi_word_2)))
                 (bvule (bvmul #x00000002 ((_ extract 31 0) abi_word_2))
                        (bvmul #x00000003 ((_ extract 31 0) abi_word_2)))
                 (bvule (bvmul #x00000003 ((_ extract 31 0) abi_word_2))
                        (bvmul #x00000006 ((_ extract 31 0) abi_word_2)))
                 (not a!23)))
      (a!28 (bvor (ite (= ((_ extract 31 0) abi_word_4) #x00000000)
                       #xffffffffffffffff
                       #xfffffffffffffffe)
                  a!27))
      (a!55 (not (and a!54 (not (= a!52 #x00000000ffffffff)))))
      (a!74 (not (and a!73 (not (= a!71 #x00000000ffffffff)))))
      (a!101 (and (not (= (bvnot a!2) #x0000000000000000))
                  (not (= (bvnot a!3) #x0000000000000000))
                  (bvule ((_ extract 31 0) abi_word_0)
                         ((_ extract 31 0) abi_word_4))
                  (bvule ((_ extract 31 0) abi_word_2)
                         ((_ extract 31 0) abi_word_4))
                  (not a!8)
                  (bvule ((_ extract 31 0) abi_word_0)
                         (bvmul #x00000002 ((_ extract 31 0) abi_word_0)))
                  (bvule (bvmul #x00000002 ((_ extract 31 0) abi_word_0))
                         (bvmul #x00000003 ((_ extract 31 0) abi_word_0)))
                  (bvule (bvmul #x00000003 ((_ extract 31 0) abi_word_0))
                         (bvmul #x00000006 ((_ extract 31 0) abi_word_0)))
                  a!15
                  (bvule ((_ extract 31 0) abi_word_2)
                         (bvmul #x00000002 ((_ extract 31 0) abi_word_2)))
                  (bvule (bvmul #x00000002 ((_ extract 31 0) abi_word_2))
                         (bvmul #x00000003 ((_ extract 31 0) abi_word_2)))
                  (bvule (bvmul #x00000003 ((_ extract 31 0) abi_word_2))
                         (bvmul #x00000006 ((_ extract 31 0) abi_word_2)))
                  a!23))
      (a!104 (and (not (= (bvnot a!2) #x0000000000000000))
                  (not (= (bvnot a!3) #x0000000000000000))
                  (bvule ((_ extract 31 0) abi_word_0)
                         ((_ extract 31 0) abi_word_4))
                  (bvule ((_ extract 31 0) abi_word_2)
                         ((_ extract 31 0) abi_word_4))
                  a!8))
      (a!105 (and (not (= (bvnot a!2) #x0000000000000000))
                  (= (bvnot a!3) #x0000000000000000))))
(let ((a!25 (or a!4 a!5 a!10 a!12 a!14 a!16 a!18 a!20 a!22 a!24 false))
      (a!81 (and (not (= (bvnot a!28) #x0000000000000000))
                 (not a!31)
                 (bvule ((_ extract 31 0) abi_word_0)
                        ((_ extract 31 0) abi_word_4))
                 (not (and a!33 (not a!34)))
                 (bvule ((_ extract 31 0) abi_word_2)
                        ((_ extract 31 0) abi_word_4))
                 (not (and a!36 (not a!37)))
                 (not (= (bvnot a!42) #x0000000000000000))
                 a!44
                 (not (and a!45 (not a!46)))
                 a!48
                 (not (and a!49 (not a!51)))
                 a!53
                 a!55
                 a!57
                 (not (and a!59 (not a!61)))
                 a!63
                 (not (and a!64 (not a!65)))
                 a!67
                 (not (and a!68 (not a!70)))
                 a!72
                 a!74
                 a!76
                 a!78
                 (not a!80)))
      (a!82 (and (not (= (bvnot a!28) #x0000000000000000))
                 (not a!31)
                 (bvule ((_ extract 31 0) abi_word_0)
                        ((_ extract 31 0) abi_word_4))
                 (not (and a!33 (not a!34)))
                 (bvule ((_ extract 31 0) abi_word_2)
                        ((_ extract 31 0) abi_word_4))
                 (not (and a!36 (not a!37)))
                 (not (= (bvnot a!42) #x0000000000000000))
                 a!44
                 (not (and a!45 (not a!46)))
                 a!48
                 (not (and a!49 (not a!51)))
                 a!53
                 a!55
                 a!57
                 (not (and a!59 (not a!61)))
                 a!63
                 (not (and a!64 (not a!65)))
                 a!67
                 (not (and a!68 (not a!70)))
                 a!72
                 a!74
                 (not a!76)))
      (a!83 (and (not (= (bvnot a!28) #x0000000000000000))
                 (not a!31)
                 (bvule ((_ extract 31 0) abi_word_0)
                        ((_ extract 31 0) abi_word_4))
                 (not (and a!33 (not a!34)))
                 (bvule ((_ extract 31 0) abi_word_2)
                        ((_ extract 31 0) abi_word_4))
                 (not (and a!36 (not a!37)))
                 (not (= (bvnot a!42) #x0000000000000000))
                 a!44
                 (not (and a!45 (not a!46)))
                 a!48
                 (not (and a!49 (not a!51)))
                 a!53
                 a!55
                 a!57
                 (not (and a!59 (not a!61)))
                 a!63
                 (not (and a!64 (not a!65)))
                 a!67
                 (not (and a!68 (not a!70)))
                 a!72
                 a!73
                 (not (= a!71 #x00000000ffffffff))))
      (a!84 (and (not (= (bvnot a!28) #x0000000000000000))
                 (not a!31)
                 (bvule ((_ extract 31 0) abi_word_0)
                        ((_ extract 31 0) abi_word_4))
                 (not (and a!33 (not a!34)))
                 (bvule ((_ extract 31 0) abi_word_2)
                        ((_ extract 31 0) abi_word_4))
                 (not (and a!36 (not a!37)))
                 (not (= (bvnot a!42) #x0000000000000000))
                 a!44
                 (not (and a!45 (not a!46)))
                 a!48
                 (not (and a!49 (not a!51)))
                 a!53
                 a!55
                 a!57
                 (not (and a!59 (not a!61)))
                 a!63
                 (not (and a!64 (not a!65)))
                 a!67
                 (not (and a!68 (not a!70)))
                 (not a!72)))
      (a!85 (and (not (= (bvnot a!28) #x0000000000000000))
                 (not a!31)
                 (bvule ((_ extract 31 0) abi_word_0)
                        ((_ extract 31 0) abi_word_4))
                 (not (and a!33 (not a!34)))
                 (bvule ((_ extract 31 0) abi_word_2)
                        ((_ extract 31 0) abi_word_4))
                 (not (and a!36 (not a!37)))
                 (not (= (bvnot a!42) #x0000000000000000))
                 a!44
                 (not (and a!45 (not a!46)))
                 a!48
                 (not (and a!49 (not a!51)))
                 a!53
                 a!55
                 a!57
                 (not (and a!59 (not a!61)))
                 a!63
                 (not (and a!64 (not a!65)))
                 a!67
                 a!68
                 (not a!70)))
      (a!86 (and (not (= (bvnot a!28) #x0000000000000000))
                 (not a!31)
                 (bvule ((_ extract 31 0) abi_word_0)
                        ((_ extract 31 0) abi_word_4))
                 (not (and a!33 (not a!34)))
                 (bvule ((_ extract 31 0) abi_word_2)
                        ((_ extract 31 0) abi_word_4))
                 (not (and a!36 (not a!37)))
                 (not (= (bvnot a!42) #x0000000000000000))
                 a!44
                 (not (and a!45 (not a!46)))
                 a!48
                 (not (and a!49 (not a!51)))
                 a!53
                 a!55
                 a!57
                 (not (and a!59 (not a!61)))
                 a!63
                 (not (and a!64 (not a!65)))
                 (not a!67)))
      (a!87 (and (not (= (bvnot a!28) #x0000000000000000))
                 (not a!31)
                 (bvule ((_ extract 31 0) abi_word_0)
                        ((_ extract 31 0) abi_word_4))
                 (not (and a!33 (not a!34)))
                 (bvule ((_ extract 31 0) abi_word_2)
                        ((_ extract 31 0) abi_word_4))
                 (not (and a!36 (not a!37)))
                 (not (= (bvnot a!42) #x0000000000000000))
                 a!44
                 (not (and a!45 (not a!46)))
                 a!48
                 (not (and a!49 (not a!51)))
                 a!53
                 a!55
                 a!57
                 (not (and a!59 (not a!61)))
                 a!63
                 a!64
                 (not a!65)))
      (a!88 (and (not (= (bvnot a!28) #x0000000000000000))
                 (not a!31)
                 (bvule ((_ extract 31 0) abi_word_0)
                        ((_ extract 31 0) abi_word_4))
                 (not (and a!33 (not a!34)))
                 (bvule ((_ extract 31 0) abi_word_2)
                        ((_ extract 31 0) abi_word_4))
                 (not (and a!36 (not a!37)))
                 (not (= (bvnot a!42) #x0000000000000000))
                 a!44
                 (not (and a!45 (not a!46)))
                 a!48
                 (not (and a!49 (not a!51)))
                 a!53
                 a!55
                 a!57
                 (not (and a!59 (not a!61)))
                 (not a!63)))
      (a!89 (and (not (= (bvnot a!28) #x0000000000000000))
                 (not a!31)
                 (bvule ((_ extract 31 0) abi_word_0)
                        ((_ extract 31 0) abi_word_4))
                 (not (and a!33 (not a!34)))
                 (bvule ((_ extract 31 0) abi_word_2)
                        ((_ extract 31 0) abi_word_4))
                 (not (and a!36 (not a!37)))
                 (not (= (bvnot a!42) #x0000000000000000))
                 a!44
                 (not (and a!45 (not a!46)))
                 a!48
                 (not (and a!49 (not a!51)))
                 a!53
                 a!55
                 a!57
                 a!59
                 (not a!61)))
      (a!90 (and (not (= (bvnot a!28) #x0000000000000000))
                 (not a!31)
                 (bvule ((_ extract 31 0) abi_word_0)
                        ((_ extract 31 0) abi_word_4))
                 (not (and a!33 (not a!34)))
                 (bvule ((_ extract 31 0) abi_word_2)
                        ((_ extract 31 0) abi_word_4))
                 (not (and a!36 (not a!37)))
                 (not (= (bvnot a!42) #x0000000000000000))
                 a!44
                 (not (and a!45 (not a!46)))
                 a!48
                 (not (and a!49 (not a!51)))
                 a!53
                 a!55
                 (not a!57)))
      (a!91 (and (not (= (bvnot a!28) #x0000000000000000))
                 (not a!31)
                 (bvule ((_ extract 31 0) abi_word_0)
                        ((_ extract 31 0) abi_word_4))
                 (not (and a!33 (not a!34)))
                 (bvule ((_ extract 31 0) abi_word_2)
                        ((_ extract 31 0) abi_word_4))
                 (not (and a!36 (not a!37)))
                 (not (= (bvnot a!42) #x0000000000000000))
                 a!44
                 (not (and a!45 (not a!46)))
                 a!48
                 (not (and a!49 (not a!51)))
                 a!53
                 a!54
                 (not (= a!52 #x00000000ffffffff))))
      (a!92 (and (not (= (bvnot a!28) #x0000000000000000))
                 (not a!31)
                 (bvule ((_ extract 31 0) abi_word_0)
                        ((_ extract 31 0) abi_word_4))
                 (not (and a!33 (not a!34)))
                 (bvule ((_ extract 31 0) abi_word_2)
                        ((_ extract 31 0) abi_word_4))
                 (not (and a!36 (not a!37)))
                 (not (= (bvnot a!42) #x0000000000000000))
                 a!44
                 (not (and a!45 (not a!46)))
                 a!48
                 (not (and a!49 (not a!51)))
                 (not a!53)))
      (a!93 (and (not (= (bvnot a!28) #x0000000000000000))
                 (not a!31)
                 (bvule ((_ extract 31 0) abi_word_0)
                        ((_ extract 31 0) abi_word_4))
                 (not (and a!33 (not a!34)))
                 (bvule ((_ extract 31 0) abi_word_2)
                        ((_ extract 31 0) abi_word_4))
                 (not (and a!36 (not a!37)))
                 (not (= (bvnot a!42) #x0000000000000000))
                 a!44
                 (not (and a!45 (not a!46)))
                 a!48
                 a!49
                 (not a!51)))
      (a!94 (and (not (= (bvnot a!28) #x0000000000000000))
                 (not a!31)
                 (bvule ((_ extract 31 0) abi_word_0)
                        ((_ extract 31 0) abi_word_4))
                 (not (and a!33 (not a!34)))
                 (bvule ((_ extract 31 0) abi_word_2)
                        ((_ extract 31 0) abi_word_4))
                 (not (and a!36 (not a!37)))
                 (not (= (bvnot a!42) #x0000000000000000))
                 a!44
                 (not (and a!45 (not a!46)))
                 (not a!48)))
      (a!95 (and (not (= (bvnot a!28) #x0000000000000000))
                 (not a!31)
                 (bvule ((_ extract 31 0) abi_word_0)
                        ((_ extract 31 0) abi_word_4))
                 (not (and a!33 (not a!34)))
                 (bvule ((_ extract 31 0) abi_word_2)
                        ((_ extract 31 0) abi_word_4))
                 (not (and a!36 (not a!37)))
                 (not (= (bvnot a!42) #x0000000000000000))
                 a!44
                 a!45
                 (not a!46)))
      (a!96 (and (not (= (bvnot a!28) #x0000000000000000))
                 (not a!31)
                 (bvule ((_ extract 31 0) abi_word_0)
                        ((_ extract 31 0) abi_word_4))
                 (not (and a!33 (not a!34)))
                 (bvule ((_ extract 31 0) abi_word_2)
                        ((_ extract 31 0) abi_word_4))
                 (not (and a!36 (not a!37)))
                 (not (= (bvnot a!42) #x0000000000000000))
                 (not a!44)))
      (a!97 (and (not (= (bvnot a!28) #x0000000000000000))
                 (not a!31)
                 (bvule ((_ extract 31 0) abi_word_0)
                        ((_ extract 31 0) abi_word_4))
                 (not (and a!33 (not a!34)))
                 (bvule ((_ extract 31 0) abi_word_2)
                        ((_ extract 31 0) abi_word_4))
                 a!36
                 (not a!37)))
      (a!98 (and (not (= (bvnot a!28) #x0000000000000000))
                 (not a!31)
                 (bvule ((_ extract 31 0) abi_word_0)
                        ((_ extract 31 0) abi_word_4))
                 (not (and a!33 (not a!34)))
                 (not (bvule ((_ extract 31 0) abi_word_2)
                             ((_ extract 31 0) abi_word_4)))))
      (a!99 (and (not (= (bvnot a!28) #x0000000000000000))
                 (not a!31)
                 (bvule ((_ extract 31 0) abi_word_0)
                        ((_ extract 31 0) abi_word_4))
                 a!33
                 (not a!34)))
      (a!100 (and (not (= (bvnot a!28) #x0000000000000000))
                  (not a!31)
                  (not (bvule ((_ extract 31 0) abi_word_0)
                              ((_ extract 31 0) abi_word_4)))))
      (a!106 (ite a!105
                  #x0000000000000002
                  (ite (= (bvnot a!2) #x0000000000000000)
                       #x0000000000000002
                       #x0000000000000000)))
      (a!110 (and (not (= (bvnot a!28) #x0000000000000000)) a!31))
      (a!111 (and (not (= (bvnot a!28) #x0000000000000000))
                  (not a!31)
                  (bvule ((_ extract 31 0) abi_word_0)
                         ((_ extract 31 0) abi_word_4))
                  (not (and a!33 (not a!34)))
                  (bvule ((_ extract 31 0) abi_word_2)
                         ((_ extract 31 0) abi_word_4))
                  (not (and a!36 (not a!37)))
                  (= (bvnot a!42) #x0000000000000000)))
      (a!112 (and (not (= (bvnot a!28) #x0000000000000000))
                  (not a!31)
                  (bvule ((_ extract 31 0) abi_word_0)
                         ((_ extract 31 0) abi_word_4))
                  (not (and a!33 (not a!34)))
                  (bvule ((_ extract 31 0) abi_word_2)
                         ((_ extract 31 0) abi_word_4))
                  (not (and a!36 (not a!37)))
                  (not (= (bvnot a!42) #x0000000000000000))
                  a!44
                  (not (and a!45 (not a!46)))
                  a!48
                  (not (and a!49 (not a!51)))
                  a!53
                  a!55
                  a!57
                  (not (and a!59 (not a!61)))
                  a!63
                  (not (and a!64 (not a!65)))
                  a!67
                  (not (and a!68 (not a!70)))
                  a!72
                  a!74
                  a!76
                  (not (and a!78 (not a!80)))
                  (not (= (bvnot a!103) #x0000000000000000))))
      (a!113 (and (not (= (bvnot a!28) #x0000000000000000))
                  (not a!31)
                  (bvule ((_ extract 31 0) abi_word_0)
                         ((_ extract 31 0) abi_word_4))
                  (not (and a!33 (not a!34)))
                  (bvule ((_ extract 31 0) abi_word_2)
                         ((_ extract 31 0) abi_word_4))
                  (not (and a!36 (not a!37)))
                  (not (= (bvnot a!42) #x0000000000000000))
                  a!44
                  (not (and a!45 (not a!46)))
                  a!48
                  (not (and a!49 (not a!51)))
                  a!53
                  a!55
                  a!57
                  (not (and a!59 (not a!61)))
                  a!63
                  (not (and a!64 (not a!65)))
                  a!67
                  (not (and a!68 (not a!70)))
                  a!72
                  a!74
                  a!76
                  (not (and a!78 (not a!80)))
                  (= (bvnot a!103) #x0000000000000000)))
      (a!121 (ite a!105
                  initial_caller_bytes
                  (ite (= (bvnot a!2) #x0000000000000000)
                       initial_caller_bytes
                       initial_caller_bytes))))
(let ((a!107 (ite a!10
                  #x0000000000000000
                  (ite a!104
                       #x0000000000000002
                       (ite a!5
                            #x0000000000000000
                            (ite a!4 #x0000000000000000 a!106)))))
      (a!114 (ite a!82
                  #x0000000000000000
                  (ite a!81
                       #x0000000000000000
                       (ite a!112
                            #x0000000000000001
                            (ite a!113 #x0000000000000000 #x0000000000000000)))))
      (a!122 (ite a!10
                  initial_caller_bytes
                  (ite a!104
                       initial_caller_bytes
                       (ite a!5
                            initial_caller_bytes
                            (ite a!4 initial_caller_bytes a!121)))))
      (a!125 (ite a!82
                  initial_caller_bytes
                  (ite a!81
                       initial_caller_bytes
                       (ite a!112
                            initial_caller_bytes
                            (ite a!113
                                 initial_caller_bytes
                                 initial_caller_bytes))))))
(let ((a!108 (ite a!18
                  #x0000000000000000
                  (ite a!16
                       #x0000000000000000
                       (ite a!14
                            #x0000000000000000
                            (ite a!12 #x0000000000000000 a!107)))))
      (a!115 (ite a!86
                  #x0000000000000000
                  (ite a!85
                       #x0000000000000000
                       (ite a!84
                            #x0000000000000000
                            (ite a!83 #x0000000000000000 a!114)))))
      (a!123 (ite a!18
                  initial_caller_bytes
                  (ite a!16
                       initial_caller_bytes
                       (ite a!14
                            initial_caller_bytes
                            (ite a!12 initial_caller_bytes a!122)))))
      (a!126 (ite a!86
                  initial_caller_bytes
                  (ite a!85
                       initial_caller_bytes
                       (ite a!84
                            initial_caller_bytes
                            (ite a!83 initial_caller_bytes a!125))))))
(let ((a!109 (ite a!101
                  (ite (= (bvnot a!103) #x0000000000000000)
                       #x0000000000000000
                       #x0000000000000001)
                  (ite a!24
                       #x0000000000000000
                       (ite a!22
                            #x0000000000000000
                            (ite a!20 #x0000000000000000 a!108)))))
      (a!116 (ite a!90
                  #x0000000000000000
                  (ite a!89
                       #x0000000000000000
                       (ite a!88
                            #x0000000000000000
                            (ite a!87 #x0000000000000000 a!115)))))
      (a!124 (ite a!101
                  initial_caller_bytes
                  (ite a!24
                       initial_caller_bytes
                       (ite a!22
                            initial_caller_bytes
                            (ite a!20 initial_caller_bytes a!123)))))
      (a!127 (ite a!90
                  initial_caller_bytes
                  (ite a!89
                       initial_caller_bytes
                       (ite a!88
                            initial_caller_bytes
                            (ite a!87 initial_caller_bytes a!126))))))
(let ((a!117 (ite a!94
                  #x0000000000000000
                  (ite a!93
                       #x0000000000000000
                       (ite a!92
                            #x0000000000000000
                            (ite a!91 #x0000000000000000 a!116)))))
      (a!128 (ite a!94
                  initial_caller_bytes
                  (ite a!93
                       initial_caller_bytes
                       (ite a!92
                            initial_caller_bytes
                            (ite a!91 initial_caller_bytes a!127))))))
(let ((a!118 (ite a!97
                  #x0000000000000000
                  (ite a!111
                       #x0000000000000002
                       (ite a!96
                            #x0000000000000000
                            (ite a!95 #x0000000000000000 a!117)))))
      (a!129 (ite a!97
                  initial_caller_bytes
                  (ite a!111
                       initial_caller_bytes
                       (ite a!96
                            initial_caller_bytes
                            (ite a!95 initial_caller_bytes a!128))))))
(let ((a!119 (ite a!110
                  #x0000000000000002
                  (ite a!100
                       #x0000000000000000
                       (ite a!99
                            #x0000000000000000
                            (ite a!98 #x0000000000000000 a!118)))))
      (a!130 (ite a!110
                  initial_caller_bytes
                  (ite a!100
                       initial_caller_bytes
                       (ite a!99
                            initial_caller_bytes
                            (ite a!98 initial_caller_bytes a!129))))))
(let ((a!120 (distinct a!109
                       (ite (= (bvnot a!28) #x0000000000000000)
                            #x0000000000000002
                            a!119)))
      (a!131 (distinct a!124
                       (ite (= (bvnot a!28) #x0000000000000000)
                            initial_caller_bytes
                            a!130))))
  (or (distinct a!25
                (or a!81
                    a!82
                    a!83
                    a!84
                    a!85
                    a!86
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
                    false))
      (and (not a!25) a!120)
      a!131)))))))))))))

(check-sat)
