(declare-fun initial_rsp () (_ BitVec 64))
(declare-fun native_register_15 () (_ BitVec 64))
(declare-fun native_register_14 () (_ BitVec 64))
(declare-fun native_register_13 () (_ BitVec 64))
(declare-fun native_register_12 () (_ BitVec 64))
(declare-fun native_register_5 () (_ BitVec 64))
(declare-fun native_register_3 () (_ BitVec 64))
(declare-fun abi_word_4 () (_ BitVec 64))
(declare-fun abi_word_2 () (_ BitVec 64))
(declare-fun abi_word_0 () (_ BitVec 64))
(declare-fun abi_word_3 () (_ BitVec 64))
(declare-fun abi_word_1 () (_ BitVec 64))
(declare-fun abi_word_5 () (_ BitVec 64))
(assert (bvuge initial_rsp #x0000000000004000))
(assert (bvule initial_rsp #xfffffffffffffff0))
(assert (= (bvand initial_rsp #x000000000000000f) #x0000000000000008))
(assert (let ((a!1 (and true
                (distinct (bvand (bvadd #xffffffffffffffb8 initial_rsp)
                                 #x000000000000000f)
                          #x0000000000000000)))
      (a!2 (or (not (= ((_ extract 31 20) abi_word_4) #x000))
               (bvule #xf4240 ((_ extract 19 0) abi_word_4))))
      (a!5 (or (not (bvule ((_ extract 31 0) abi_word_4)
                           ((_ extract 31 0) abi_word_0)))
               (= ((_ extract 31 0) abi_word_0) ((_ extract 31 0) abi_word_4))))
      (a!6 (or (not (bvule ((_ extract 31 0) abi_word_4)
                           ((_ extract 31 0) abi_word_2)))
               (= ((_ extract 31 0) abi_word_2) ((_ extract 31 0) abi_word_4))))
      (a!8 (bvadd (concat #x00000000 ((_ extract 31 0) abi_word_4))
                  (bvmul #xffffffffffffffff
                         (concat #x00000000 ((_ extract 31 0) abi_word_0)))))
      (a!10 (= (concat #x00000000 ((_ extract 31 0) abi_word_4))
               (bvadd #x00000000ffffffff
                      (concat #x00000000 ((_ extract 31 0) abi_word_0)))))
      (a!11 (bvadd (concat #x00000000 ((_ extract 31 0) abi_word_4))
                   (bvmul #xffffffffffffffff
                          (concat #x00000000 ((_ extract 31 0) abi_word_2)))))
      (a!13 (= (concat #x00000000 ((_ extract 31 0) abi_word_4))
               (bvadd #x00000000ffffffff
                      (concat #x00000000 ((_ extract 31 0) abi_word_2)))))
      (a!14 (bvule (bvadd ((_ extract 31 0) abi_word_4)
                          (bvmul #xffffffff ((_ extract 31 0) abi_word_0)))
                   ((_ extract 31 0) abi_word_1)))
      (a!15 (= ((_ extract 31 0) abi_word_1)
               (bvadd ((_ extract 31 0) abi_word_4)
                      (bvmul #xffffffff ((_ extract 31 0) abi_word_0)))))
      (a!16 (bvule (bvadd ((_ extract 31 0) abi_word_4)
                          (bvmul #xffffffff ((_ extract 31 0) abi_word_2)))
                   ((_ extract 31 0) abi_word_3)))
      (a!17 (= ((_ extract 31 0) abi_word_3)
               (bvadd ((_ extract 31 0) abi_word_4)
                      (bvmul #xffffffff ((_ extract 31 0) abi_word_2)))))
      (a!19 ((_ extract 63 32)
              (bvmul #x0000000000000002
                     (concat #x00000000 ((_ extract 31 0) abi_word_0)))))
      (a!22 (= (bvmul #x0000000000000002
                      (concat #x00000000 ((_ extract 31 0) abi_word_0)))
               #x00000000ffffffff))
      (a!23 (bvadd (concat #x00000000
                           (bvmul #x00000002 ((_ extract 31 0) abi_word_0)))
                   (concat #x00000000 ((_ extract 31 0) abi_word_0))))
      (a!26 (bvadd #x00000000ffffffff
                   (bvmul #xffffffffffffffff
                          (concat #x00000000 ((_ extract 31 0) abi_word_0)))))
      (a!28 (bvmul #x0000000000000002
                   (concat #x00000000
                           (bvmul #x00000003 ((_ extract 31 0) abi_word_0)))))
      (a!32 (bvadd (concat #x00000000
                           (bvmul #x00000006 ((_ extract 31 0) abi_word_0)))
                   (concat #x00000000 ((_ extract 31 0) abi_word_1))))
      (a!33 (bvule (bvmul #x00000006 ((_ extract 31 0) abi_word_0))
                   (bvadd (bvmul #x00000006 ((_ extract 31 0) abi_word_0))
                          ((_ extract 31 0) abi_word_1))))
      (a!35 (= (bvmul #x00000006 ((_ extract 31 0) abi_word_0))
               (bvadd #xffffffff
                      (bvmul #xffffffff ((_ extract 31 0) abi_word_1)))))
      (a!37 (bvadd #x00000000ffffffff
                   (bvmul #xffffffffffffffff
                          (concat #x00000000 ((_ extract 31 0) abi_word_1)))))
      (a!39 ((_ extract 63 32)
              (bvmul #x0000000000000002
                     (concat #x00000000 ((_ extract 31 0) abi_word_2)))))
      (a!42 (= (bvmul #x0000000000000002
                      (concat #x00000000 ((_ extract 31 0) abi_word_2)))
               #x00000000ffffffff))
      (a!43 (bvadd (concat #x00000000
                           (bvmul #x00000002 ((_ extract 31 0) abi_word_2)))
                   (concat #x00000000 ((_ extract 31 0) abi_word_2))))
      (a!46 (bvadd #x00000000ffffffff
                   (bvmul #xffffffffffffffff
                          (concat #x00000000 ((_ extract 31 0) abi_word_2)))))
      (a!48 (bvmul #x0000000000000002
                   (concat #x00000000
                           (bvmul #x00000003 ((_ extract 31 0) abi_word_2)))))
      (a!52 (bvadd (concat #x00000000
                           (bvmul #x00000006 ((_ extract 31 0) abi_word_2)))
                   (concat #x00000000 ((_ extract 31 0) abi_word_3))))
      (a!53 (bvule (bvmul #x00000006 ((_ extract 31 0) abi_word_2))
                   (bvadd (bvmul #x00000006 ((_ extract 31 0) abi_word_2))
                          ((_ extract 31 0) abi_word_3))))
      (a!55 (= (bvmul #x00000006 ((_ extract 31 0) abi_word_2))
               (bvadd #xffffffff
                      (bvmul #xffffffff ((_ extract 31 0) abi_word_3)))))
      (a!57 (bvadd #x00000000ffffffff
                   (bvmul #xffffffffffffffff
                          (concat #x00000000 ((_ extract 31 0) abi_word_3)))))
      (a!59 (bvule (bvadd (bvmul #x00000006 ((_ extract 31 0) abi_word_2))
                          ((_ extract 31 0) abi_word_3))
                   (bvadd (bvmul #x00000006 ((_ extract 31 0) abi_word_0))
                          ((_ extract 31 0) abi_word_1))))
      (a!61 (not (and (= (bvadd #x0000000000000008 initial_rsp)
                         (bvadd initial_rsp #x0000000000000008))
                      (= native_register_3 native_register_3)
                      (= native_register_5 native_register_5)
                      (= native_register_12 native_register_12)
                      (= native_register_13 native_register_13)
                      (= native_register_14 native_register_14)
                      (= native_register_15 native_register_15)))))
(let ((a!3 (ite (or (not a!2) (= ((_ extract 31 0) abi_word_4) #x000f4240))
                #xfffffffffffffffe
                #xffffffffffffffff))
      (a!7 (= (bvnot (bvor (ite a!5 #xfffffffffffffffe #xffffffffffffffff)
                           (ite a!6 #xfffffffffffffffe #xffffffffffffffff)))
              #x0000000000000000))
      (a!9 (or (not (= ((_ extract 63 32) a!8) #x00000000))
               (= ((_ extract 31 0) abi_word_4)
                  (bvadd #xffffffff ((_ extract 31 0) abi_word_0)))))
      (a!12 (or (not (= ((_ extract 63 32) a!11) #x00000000))
                (= ((_ extract 31 0) abi_word_4)
                   (bvadd #xffffffff ((_ extract 31 0) abi_word_2)))))
      (a!18 (bvor (ite (or (not a!14) a!15)
                       #xfffffffffffffffe
                       #xffffffffffffffff)
                  (ite (or (not a!16) a!17)
                       #xfffffffffffffffe
                       #xffffffffffffffff)))
      (a!20 (or (not (= a!19 #x00000000))
                (bvule ((_ extract 31 0) abi_word_0)
                       (bvmul #x00000002 ((_ extract 31 0) abi_word_0)))))
      (a!21 (or (not (= a!19 #x00000000))
                (= (bvmul #x00000002 ((_ extract 31 0) abi_word_0)) #xffffffff)))
      (a!24 (or (not (= ((_ extract 63 32) a!23) #x00000000))
                (bvule (bvmul #x00000002 ((_ extract 31 0) abi_word_0))
                       (bvmul #x00000003 ((_ extract 31 0) abi_word_0)))))
      (a!25 (or (not (= ((_ extract 63 32) a!23) #x00000000))
                (= ((_ extract 31 0) abi_word_0) #x55555555)))
      (a!27 (= (concat #x00000000
                       (bvmul #x00000002 ((_ extract 31 0) abi_word_0)))
               a!26))
      (a!29 (or (not (= ((_ extract 63 32) a!28) #x00000000))
                (bvule (bvmul #x00000003 ((_ extract 31 0) abi_word_0))
                       (bvmul #x00000006 ((_ extract 31 0) abi_word_0)))))
      (a!30 (or (not (= ((_ extract 63 32) a!28) #x00000000))
                (= (bvmul #x00000006 ((_ extract 31 0) abi_word_0)) #xffffffff)))
      (a!34 (or (not (= ((_ extract 63 32) a!32) #x00000000)) a!33))
      (a!36 (or (not (= ((_ extract 63 32) a!32) #x00000000)) a!35))
      (a!38 (= (concat #x00000000
                       (bvmul #x00000006 ((_ extract 31 0) abi_word_0)))
               a!37))
      (a!40 (or (not (= a!39 #x00000000))
                (bvule ((_ extract 31 0) abi_word_2)
                       (bvmul #x00000002 ((_ extract 31 0) abi_word_2)))))
      (a!41 (or (not (= a!39 #x00000000))
                (= (bvmul #x00000002 ((_ extract 31 0) abi_word_2)) #xffffffff)))
      (a!44 (or (not (= ((_ extract 63 32) a!43) #x00000000))
                (bvule (bvmul #x00000002 ((_ extract 31 0) abi_word_2))
                       (bvmul #x00000003 ((_ extract 31 0) abi_word_2)))))
      (a!45 (or (not (= ((_ extract 63 32) a!43) #x00000000))
                (= ((_ extract 31 0) abi_word_2) #x55555555)))
      (a!47 (= (concat #x00000000
                       (bvmul #x00000002 ((_ extract 31 0) abi_word_2)))
               a!46))
      (a!49 (or (not (= ((_ extract 63 32) a!48) #x00000000))
                (bvule (bvmul #x00000003 ((_ extract 31 0) abi_word_2))
                       (bvmul #x00000006 ((_ extract 31 0) abi_word_2)))))
      (a!50 (or (not (= ((_ extract 63 32) a!48) #x00000000))
                (= (bvmul #x00000006 ((_ extract 31 0) abi_word_2)) #xffffffff)))
      (a!54 (or (not (= ((_ extract 63 32) a!52) #x00000000)) a!53))
      (a!56 (or (not (= ((_ extract 63 32) a!52) #x00000000)) a!55))
      (a!58 (= (concat #x00000000
                       (bvmul #x00000006 ((_ extract 31 0) abi_word_2)))
               a!57))
      (a!60 (bvor (ite a!59 #xffffffffffffffff #xfffffffffffffffe)
                  (ite (= ((_ extract 31 0) abi_word_5) #x00000007)
                       #xfffffffffffffffe
                       #xffffffffffffffff))))
(let ((a!4 (bvor (ite (= ((_ extract 31 0) abi_word_4) #x00000000)
                      #xffffffffffffffff
                      #xfffffffffffffffe)
                 a!3))
      (a!31 (not (and a!30 (not (= a!28 #x00000000ffffffff)))))
      (a!51 (not (and a!50 (not (= a!48 #x00000000ffffffff))))))
(let ((a!62 (and (not (= (bvnot a!4) #x0000000000000000))
                 (not a!7)
                 (bvule ((_ extract 31 0) abi_word_0)
                        ((_ extract 31 0) abi_word_4))
                 (not (and a!9 (not a!10)))
                 (bvule ((_ extract 31 0) abi_word_2)
                        ((_ extract 31 0) abi_word_4))
                 (not (and a!12 (not a!13)))
                 (not (= (bvnot a!18) #x0000000000000000))
                 a!20
                 (not (and a!21 (not a!22)))
                 a!24
                 (not (and a!25 (not a!27)))
                 a!29
                 a!31
                 a!34
                 (not (and a!36 (not a!38)))
                 a!40
                 (not (and a!41 (not a!42)))
                 a!44
                 (not (and a!45 (not a!47)))
                 a!49
                 a!51
                 a!54
                 (not (and a!56 (not a!58)))
                 (= (bvnot a!60) #x0000000000000000)
                 a!61))
      (a!63 (and (not (= (bvnot a!4) #x0000000000000000))
                 (not a!7)
                 (bvule ((_ extract 31 0) abi_word_0)
                        ((_ extract 31 0) abi_word_4))
                 (not (and a!9 (not a!10)))
                 (bvule ((_ extract 31 0) abi_word_2)
                        ((_ extract 31 0) abi_word_4))
                 (not (and a!12 (not a!13)))
                 (not (= (bvnot a!18) #x0000000000000000))
                 a!20
                 (not (and a!21 (not a!22)))
                 a!24
                 (not (and a!25 (not a!27)))
                 a!29
                 a!31
                 a!34
                 (not (and a!36 (not a!38)))
                 a!40
                 (not (and a!41 (not a!42)))
                 a!44
                 (not (and a!45 (not a!47)))
                 a!49
                 a!51
                 a!54
                 (not (and a!56 (not a!58)))
                 (not (= (bvnot a!60) #x0000000000000000))
                 a!61))
      (a!64 (and (not (= (bvnot a!4) #x0000000000000000))
                 (not a!7)
                 (bvule ((_ extract 31 0) abi_word_0)
                        ((_ extract 31 0) abi_word_4))
                 (not (and a!9 (not a!10)))
                 (bvule ((_ extract 31 0) abi_word_2)
                        ((_ extract 31 0) abi_word_4))
                 (not (and a!12 (not a!13)))
                 (not (= (bvnot a!18) #x0000000000000000))
                 a!20
                 (not (and a!21 (not a!22)))
                 a!24
                 (not (and a!25 (not a!27)))
                 a!29
                 a!31
                 a!34
                 (not (and a!36 (not a!38)))
                 a!40
                 (not (and a!41 (not a!42)))
                 a!44
                 (not (and a!45 (not a!47)))
                 a!49
                 a!51
                 a!54
                 a!56
                 (not a!58)
                 (distinct (bvand (bvadd #xfffffffffffffd98 initial_rsp)
                                  #x000000000000000f)
                           #x0000000000000000)))
      (a!65 (and (not (= (bvnot a!4) #x0000000000000000))
                 (not a!7)
                 (bvule ((_ extract 31 0) abi_word_0)
                        ((_ extract 31 0) abi_word_4))
                 (not (and a!9 (not a!10)))
                 (bvule ((_ extract 31 0) abi_word_2)
                        ((_ extract 31 0) abi_word_4))
                 (not (and a!12 (not a!13)))
                 (not (= (bvnot a!18) #x0000000000000000))
                 a!20
                 (not (and a!21 (not a!22)))
                 a!24
                 (not (and a!25 (not a!27)))
                 a!29
                 a!31
                 a!34
                 (not (and a!36 (not a!38)))
                 a!40
                 (not (and a!41 (not a!42)))
                 a!44
                 (not (and a!45 (not a!47)))
                 a!49
                 a!51
                 (not a!54)
                 (distinct (bvand (bvadd #xfffffffffffffd98 initial_rsp)
                                  #x000000000000000f)
                           #x0000000000000000)))
      (a!66 (and (not (= (bvnot a!4) #x0000000000000000))
                 (not a!7)
                 (bvule ((_ extract 31 0) abi_word_0)
                        ((_ extract 31 0) abi_word_4))
                 (not (and a!9 (not a!10)))
                 (bvule ((_ extract 31 0) abi_word_2)
                        ((_ extract 31 0) abi_word_4))
                 (not (and a!12 (not a!13)))
                 (not (= (bvnot a!18) #x0000000000000000))
                 a!20
                 (not (and a!21 (not a!22)))
                 a!24
                 (not (and a!25 (not a!27)))
                 a!29
                 a!31
                 a!34
                 (not (and a!36 (not a!38)))
                 a!40
                 (not (and a!41 (not a!42)))
                 a!44
                 (not (and a!45 (not a!47)))
                 a!49
                 a!50
                 (not (= a!48 #x00000000ffffffff))
                 (distinct (bvand (bvadd #xfffffffffffffd98 initial_rsp)
                                  #x000000000000000f)
                           #x0000000000000000)))
      (a!67 (and (not (= (bvnot a!4) #x0000000000000000))
                 (not a!7)
                 (bvule ((_ extract 31 0) abi_word_0)
                        ((_ extract 31 0) abi_word_4))
                 (not (and a!9 (not a!10)))
                 (bvule ((_ extract 31 0) abi_word_2)
                        ((_ extract 31 0) abi_word_4))
                 (not (and a!12 (not a!13)))
                 (not (= (bvnot a!18) #x0000000000000000))
                 a!20
                 (not (and a!21 (not a!22)))
                 a!24
                 (not (and a!25 (not a!27)))
                 a!29
                 a!31
                 a!34
                 (not (and a!36 (not a!38)))
                 a!40
                 (not (and a!41 (not a!42)))
                 a!44
                 (not (and a!45 (not a!47)))
                 (not a!49)
                 (distinct (bvand (bvadd #xfffffffffffffd98 initial_rsp)
                                  #x000000000000000f)
                           #x0000000000000000)))
      (a!68 (and (not (= (bvnot a!4) #x0000000000000000))
                 (not a!7)
                 (bvule ((_ extract 31 0) abi_word_0)
                        ((_ extract 31 0) abi_word_4))
                 (not (and a!9 (not a!10)))
                 (bvule ((_ extract 31 0) abi_word_2)
                        ((_ extract 31 0) abi_word_4))
                 (not (and a!12 (not a!13)))
                 (not (= (bvnot a!18) #x0000000000000000))
                 a!20
                 (not (and a!21 (not a!22)))
                 a!24
                 (not (and a!25 (not a!27)))
                 a!29
                 a!31
                 a!34
                 (not (and a!36 (not a!38)))
                 a!40
                 (not (and a!41 (not a!42)))
                 a!44
                 a!45
                 (not a!47)
                 (distinct (bvand (bvadd #xfffffffffffffd98 initial_rsp)
                                  #x000000000000000f)
                           #x0000000000000000)))
      (a!69 (and (not (= (bvnot a!4) #x0000000000000000))
                 (not a!7)
                 (bvule ((_ extract 31 0) abi_word_0)
                        ((_ extract 31 0) abi_word_4))
                 (not (and a!9 (not a!10)))
                 (bvule ((_ extract 31 0) abi_word_2)
                        ((_ extract 31 0) abi_word_4))
                 (not (and a!12 (not a!13)))
                 (not (= (bvnot a!18) #x0000000000000000))
                 a!20
                 (not (and a!21 (not a!22)))
                 a!24
                 (not (and a!25 (not a!27)))
                 a!29
                 a!31
                 a!34
                 (not (and a!36 (not a!38)))
                 a!40
                 (not (and a!41 (not a!42)))
                 (not a!44)
                 (distinct (bvand (bvadd #xfffffffffffffd98 initial_rsp)
                                  #x000000000000000f)
                           #x0000000000000000)))
      (a!70 (and (not (= (bvnot a!4) #x0000000000000000))
                 (not a!7)
                 (bvule ((_ extract 31 0) abi_word_0)
                        ((_ extract 31 0) abi_word_4))
                 (not (and a!9 (not a!10)))
                 (bvule ((_ extract 31 0) abi_word_2)
                        ((_ extract 31 0) abi_word_4))
                 (not (and a!12 (not a!13)))
                 (not (= (bvnot a!18) #x0000000000000000))
                 a!20
                 (not (and a!21 (not a!22)))
                 a!24
                 (not (and a!25 (not a!27)))
                 a!29
                 a!31
                 a!34
                 (not (and a!36 (not a!38)))
                 a!40
                 a!41
                 (not a!42)
                 (distinct (bvand (bvadd #xfffffffffffffd98 initial_rsp)
                                  #x000000000000000f)
                           #x0000000000000000)))
      (a!71 (and (not (= (bvnot a!4) #x0000000000000000))
                 (not a!7)
                 (bvule ((_ extract 31 0) abi_word_0)
                        ((_ extract 31 0) abi_word_4))
                 (not (and a!9 (not a!10)))
                 (bvule ((_ extract 31 0) abi_word_2)
                        ((_ extract 31 0) abi_word_4))
                 (not (and a!12 (not a!13)))
                 (not (= (bvnot a!18) #x0000000000000000))
                 a!20
                 (not (and a!21 (not a!22)))
                 a!24
                 (not (and a!25 (not a!27)))
                 a!29
                 a!31
                 a!34
                 (not (and a!36 (not a!38)))
                 (not a!40)
                 (distinct (bvand (bvadd #xfffffffffffffd98 initial_rsp)
                                  #x000000000000000f)
                           #x0000000000000000)))
      (a!72 (and (not (= (bvnot a!4) #x0000000000000000))
                 (not a!7)
                 (bvule ((_ extract 31 0) abi_word_0)
                        ((_ extract 31 0) abi_word_4))
                 (not (and a!9 (not a!10)))
                 (bvule ((_ extract 31 0) abi_word_2)
                        ((_ extract 31 0) abi_word_4))
                 (not (and a!12 (not a!13)))
                 (not (= (bvnot a!18) #x0000000000000000))
                 a!20
                 (not (and a!21 (not a!22)))
                 a!24
                 (not (and a!25 (not a!27)))
                 a!29
                 a!31
                 a!34
                 a!36
                 (not a!38)
                 (distinct (bvand (bvadd #xfffffffffffffd98 initial_rsp)
                                  #x000000000000000f)
                           #x0000000000000000)))
      (a!73 (and (not (= (bvnot a!4) #x0000000000000000))
                 (not a!7)
                 (bvule ((_ extract 31 0) abi_word_0)
                        ((_ extract 31 0) abi_word_4))
                 (not (and a!9 (not a!10)))
                 (bvule ((_ extract 31 0) abi_word_2)
                        ((_ extract 31 0) abi_word_4))
                 (not (and a!12 (not a!13)))
                 (not (= (bvnot a!18) #x0000000000000000))
                 a!20
                 (not (and a!21 (not a!22)))
                 a!24
                 (not (and a!25 (not a!27)))
                 a!29
                 a!31
                 (not a!34)
                 (distinct (bvand (bvadd #xfffffffffffffd98 initial_rsp)
                                  #x000000000000000f)
                           #x0000000000000000)))
      (a!74 (and (not (= (bvnot a!4) #x0000000000000000))
                 (not a!7)
                 (bvule ((_ extract 31 0) abi_word_0)
                        ((_ extract 31 0) abi_word_4))
                 (not (and a!9 (not a!10)))
                 (bvule ((_ extract 31 0) abi_word_2)
                        ((_ extract 31 0) abi_word_4))
                 (not (and a!12 (not a!13)))
                 (not (= (bvnot a!18) #x0000000000000000))
                 a!20
                 (not (and a!21 (not a!22)))
                 a!24
                 (not (and a!25 (not a!27)))
                 a!29
                 a!30
                 (not (= a!28 #x00000000ffffffff))
                 (distinct (bvand (bvadd #xfffffffffffffd98 initial_rsp)
                                  #x000000000000000f)
                           #x0000000000000000)))
      (a!75 (and (not (= (bvnot a!4) #x0000000000000000))
                 (not a!7)
                 (bvule ((_ extract 31 0) abi_word_0)
                        ((_ extract 31 0) abi_word_4))
                 (not (and a!9 (not a!10)))
                 (bvule ((_ extract 31 0) abi_word_2)
                        ((_ extract 31 0) abi_word_4))
                 (not (and a!12 (not a!13)))
                 (not (= (bvnot a!18) #x0000000000000000))
                 a!20
                 (not (and a!21 (not a!22)))
                 a!24
                 (not (and a!25 (not a!27)))
                 (not a!29)
                 (distinct (bvand (bvadd #xfffffffffffffd98 initial_rsp)
                                  #x000000000000000f)
                           #x0000000000000000)))
      (a!76 (and (not (= (bvnot a!4) #x0000000000000000))
                 (not a!7)
                 (bvule ((_ extract 31 0) abi_word_0)
                        ((_ extract 31 0) abi_word_4))
                 (not (and a!9 (not a!10)))
                 (bvule ((_ extract 31 0) abi_word_2)
                        ((_ extract 31 0) abi_word_4))
                 (not (and a!12 (not a!13)))
                 (not (= (bvnot a!18) #x0000000000000000))
                 a!20
                 (not (and a!21 (not a!22)))
                 a!24
                 a!25
                 (not a!27)
                 (distinct (bvand (bvadd #xfffffffffffffd98 initial_rsp)
                                  #x000000000000000f)
                           #x0000000000000000)))
      (a!77 (and (not (= (bvnot a!4) #x0000000000000000))
                 (not a!7)
                 (bvule ((_ extract 31 0) abi_word_0)
                        ((_ extract 31 0) abi_word_4))
                 (not (and a!9 (not a!10)))
                 (bvule ((_ extract 31 0) abi_word_2)
                        ((_ extract 31 0) abi_word_4))
                 (not (and a!12 (not a!13)))
                 (not (= (bvnot a!18) #x0000000000000000))
                 a!20
                 (not (and a!21 (not a!22)))
                 (not a!24)
                 (distinct (bvand (bvadd #xfffffffffffffd98 initial_rsp)
                                  #x000000000000000f)
                           #x0000000000000000)))
      (a!78 (and (not (= (bvnot a!4) #x0000000000000000))
                 (not a!7)
                 (bvule ((_ extract 31 0) abi_word_0)
                        ((_ extract 31 0) abi_word_4))
                 (not (and a!9 (not a!10)))
                 (bvule ((_ extract 31 0) abi_word_2)
                        ((_ extract 31 0) abi_word_4))
                 (not (and a!12 (not a!13)))
                 (not (= (bvnot a!18) #x0000000000000000))
                 a!20
                 a!21
                 (not a!22)
                 (distinct (bvand (bvadd #xfffffffffffffd98 initial_rsp)
                                  #x000000000000000f)
                           #x0000000000000000)))
      (a!79 (and (not (= (bvnot a!4) #x0000000000000000))
                 (not a!7)
                 (bvule ((_ extract 31 0) abi_word_0)
                        ((_ extract 31 0) abi_word_4))
                 (not (and a!9 (not a!10)))
                 (bvule ((_ extract 31 0) abi_word_2)
                        ((_ extract 31 0) abi_word_4))
                 (not (and a!12 (not a!13)))
                 (not (= (bvnot a!18) #x0000000000000000))
                 (not a!20)
                 (distinct (bvand (bvadd #xfffffffffffffd98 initial_rsp)
                                  #x000000000000000f)
                           #x0000000000000000)))
      (a!80 (and (not (= (bvnot a!4) #x0000000000000000))
                 (not a!7)
                 (bvule ((_ extract 31 0) abi_word_0)
                        ((_ extract 31 0) abi_word_4))
                 (not (and a!9 (not a!10)))
                 (bvule ((_ extract 31 0) abi_word_2)
                        ((_ extract 31 0) abi_word_4))
                 (not (and a!12 (not a!13)))
                 (= (bvnot a!18) #x0000000000000000)
                 a!61))
      (a!81 (and (not (= (bvnot a!4) #x0000000000000000))
                 (not a!7)
                 (bvule ((_ extract 31 0) abi_word_0)
                        ((_ extract 31 0) abi_word_4))
                 (not (and a!9 (not a!10)))
                 (bvule ((_ extract 31 0) abi_word_2)
                        ((_ extract 31 0) abi_word_4))
                 a!12
                 (not a!13)
                 (distinct (bvand (bvadd #xfffffffffffffd98 initial_rsp)
                                  #x000000000000000f)
                           #x0000000000000000)))
      (a!82 (and (not (= (bvnot a!4) #x0000000000000000))
                 (not a!7)
                 (bvule ((_ extract 31 0) abi_word_0)
                        ((_ extract 31 0) abi_word_4))
                 (not (and a!9 (not a!10)))
                 (not (bvule ((_ extract 31 0) abi_word_2)
                             ((_ extract 31 0) abi_word_4)))
                 (distinct (bvand (bvadd #xfffffffffffffd98 initial_rsp)
                                  #x000000000000000f)
                           #x0000000000000000)))
      (a!83 (and (not (= (bvnot a!4) #x0000000000000000))
                 (not a!7)
                 (bvule ((_ extract 31 0) abi_word_0)
                        ((_ extract 31 0) abi_word_4))
                 a!9
                 (not a!10)
                 (distinct (bvand (bvadd #xfffffffffffffd98 initial_rsp)
                                  #x000000000000000f)
                           #x0000000000000000)))
      (a!84 (and (not (= (bvnot a!4) #x0000000000000000))
                 (not a!7)
                 (not (bvule ((_ extract 31 0) abi_word_0)
                             ((_ extract 31 0) abi_word_4)))
                 (distinct (bvand (bvadd #xfffffffffffffd98 initial_rsp)
                                  #x000000000000000f)
                           #x0000000000000000)))
      (a!85 (and (not (= (bvnot a!4) #x0000000000000000)) a!7 a!61)))
  (or a!1
      a!62
      a!63
      a!64
      a!65
      a!66
      a!67
      a!68
      a!69
      a!70
      a!71
      a!72
      a!73
      a!74
      a!75
      a!76
      a!77
      a!78
      a!79
      a!80
      a!81
      a!82
      a!83
      a!84
      a!85
      (and (= (bvnot a!4) #x0000000000000000) a!61)
      false))))))

(check-sat)
