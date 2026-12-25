(declare-fun initial_rsp () (_ BitVec 64))
(declare-fun initial_caller_bytes () (Array (_ BitVec 64) (_ BitVec 8)))
(declare-fun abi_word_2 () (_ BitVec 64))
(declare-fun abi_word_1 () (_ BitVec 64))
(declare-fun abi_word_0 () (_ BitVec 64))
(assert (bvuge initial_rsp #x0000000000004000))
(assert (bvule initial_rsp #xfffffffffffffff0))
(assert (= (bvand initial_rsp #x000000000000000f) #x0000000000000008))
(assert (let ((a!1 (ite (and (= ((_ extract 63 17) abi_word_0)
                        #b00000000000000000000000000000000000000000000000)
                     (bvule ((_ extract 16 0) abi_word_0) #b10000000000000000))
                #xfffffffffffffffe
                #xffffffffffffffff))
      (a!2 (ite (and (= ((_ extract 63 18) abi_word_1)
                        #b0000000000000000000000000000000000000000000000)
                     (bvule ((_ extract 17 0) abi_word_1) #b100000000000000000))
                #xfffffffffffffffe
                #xffffffffffffffff))
      (a!3 (ite (and (= ((_ extract 63 18) abi_word_2)
                        #b0000000000000000000000000000000000000000000000)
                     (bvule ((_ extract 17 0) abi_word_2) #b100000000000000000))
                #xfffffffffffffffe
                #xffffffffffffffff))
      (a!4 (and (= ((_ extract 63 17) (bvmul #x0000000000000002 abi_word_0))
                   #b00000000000000000000000000000000000000000000000)
                (bvule (bvmul #b00000000000000010 ((_ extract 16 0) abi_word_0))
                       #b10000000000000000)))
      (a!5 (= ((_ extract 63 17)
                (bvadd #x0000000000020000
                       abi_word_1
                       (bvmul #xffffffffffffffff abi_word_2)))
              #b00000000000000000000000000000000000000000000000))
      (a!6 (bvule (bvadd ((_ extract 16 0) abi_word_1)
                         (bvmul #b11111111111111111
                                ((_ extract 16 0) abi_word_2)))
                  #b10000000000000000))
      (a!8 (= ((_ extract 63 18)
                (bvadd #x0000000000020000
                       abi_word_1
                       (bvmul #xffffffffffffffff abi_word_2)))
              #b0000000000000000000000000000000000000000000000))
      (a!9 (bvule (bvadd #b100000000000000000
                         ((_ extract 17 0) abi_word_1)
                         (bvmul #b111111111111111111
                                ((_ extract 17 0) abi_word_2)))
                  #b110000000000000000))
      (a!12 (bvule (bvadd #b100000000000000000
                          ((_ extract 17 0) abi_word_1)
                          (bvmul #b111111111111111111
                                 ((_ extract 17 0) abi_word_2)))
                   #b100000000000000000))
      (a!17 (or (not (= ((_ extract 63 17) abi_word_0)
                        #b00000000000000000000000000000000000000000000000))
                (bvule #b10000000000000000 ((_ extract 16 0) abi_word_0))))
      (a!18 (or (not (= ((_ extract 63 18) abi_word_1)
                        #b0000000000000000000000000000000000000000000000))
                (bvule #b100000000000000000 ((_ extract 17 0) abi_word_1))))
      (a!19 (or (not (= ((_ extract 63 18) abi_word_2)
                        #b0000000000000000000000000000000000000000000000))
                (bvule #b100000000000000000 ((_ extract 17 0) abi_word_2))))
      (a!21 (bvule #b110000000000000000
                   (bvadd #b100000000000000000
                          ((_ extract 17 0) abi_word_1)
                          (bvmul #b111111111111111111
                                 ((_ extract 17 0) abi_word_2)))))
      (a!24 (bvule #b10000000000000000
                   (bvadd ((_ extract 16 0) abi_word_1)
                          (bvmul #b11111111111111111
                                 ((_ extract 16 0) abi_word_2)))))
      (a!27 (bvule #b100000000000000000
                   (bvadd #b100000000000000000
                          ((_ extract 17 0) abi_word_1)
                          (bvmul #b111111111111111111
                                 ((_ extract 17 0) abi_word_2)))))
      (a!29 (not (= ((_ extract 63 17) (bvmul #x0000000000000002 abi_word_0))
                    #b00000000000000000000000000000000000000000000000))))
(let ((a!7 (ite (and a!5 a!6)
                #x0000000000000000
                (bvadd #x0000000000010000
                       abi_word_1
                       (bvmul #xffffffffffffffff abi_word_2))))
      (a!10 (ite (and a!8 a!9)
                 #x0000000000000000
                 (bvadd #xffffffffffff0000
                        abi_word_1
                        (bvmul #xffffffffffffffff abi_word_2))))
      (a!13 (bvmul #xfffffffffff40000
                   (ite (and a!8 a!12)
                        #x0000000000000000
                        (bvadd abi_word_1 (bvmul #xffffffffffffffff abi_word_2)))))
      (a!20 (bvor (ite (or (not a!17) (= abi_word_0 #x0000000000010000))
                       #xfffffffffffffffe
                       #xffffffffffffffff)
                  (ite (or (not a!18) (= abi_word_1 #x0000000000020000))
                       #xfffffffffffffffe
                       #xffffffffffffffff)
                  (ite (or (not a!19) (= abi_word_2 #x0000000000020000))
                       #xfffffffffffffffe
                       #xffffffffffffffff)))
      (a!22 (and (or (not a!8) a!21)
                 (not (= abi_word_1 (bvadd #x0000000000010000 abi_word_2)))))
      (a!25 (and (or (not a!5) a!24)
                 (not (= abi_word_1 (bvadd #xffffffffffff0000 abi_word_2)))))
      (a!28 (ite (and (or (not a!8) a!27) (not (= abi_word_1 abi_word_2)))
                 (bvadd abi_word_1 (bvmul #xffffffffffffffff abi_word_2))
                 #x0000000000000000))
      (a!30 (or a!29
                (bvule #b10000000000000000
                       (bvmul #b00000000000000010 ((_ extract 16 0) abi_word_0))))))
(let ((a!11 (bvmul (ite a!4
                        (bvadd #x0000000000010000
                               (bvmul #xfffffffffffffffe abi_word_0))
                        (bvadd #xffffffffffff0000
                               (bvmul #x0000000000000002 abi_word_0)))
                   (bvadd #x0000000000020000
                          (bvmul #x0000000000000006 a!7)
                          (bvmul #xfffffffffffffffa a!10))))
      (a!23 (bvmul #x0000000000050000
                   (ite a!22
                        (bvadd #xffffffffffff0000
                               abi_word_1
                               (bvmul #xffffffffffffffff abi_word_2))
                        #x0000000000000000)))
      (a!26 (bvmul #x0000000000050000
                   (ite a!25
                        (bvadd #x0000000000010000
                               abi_word_1
                               (bvmul #xffffffffffffffff abi_word_2))
                        #x0000000000000000)))
      (a!31 (and a!30
                 (not (= (bvmul #x0000000000000002 abi_word_0)
                         #x0000000000010000))))
      (a!32 (bvmul #x0000000000000005
                   (ite a!25
                        (bvadd #x0000000000010000
                               abi_word_1
                               (bvmul #xffffffffffffffff abi_word_2))
                        #x0000000000000000)))
      (a!33 (bvmul #xfffffffffffffffb
                   (ite a!22
                        (bvadd #xffffffffffff0000
                               abi_word_1
                               (bvmul #xffffffffffffffff abi_word_2))
                        #x0000000000000000)))
      (a!37 (bvmul #xfffffffffffb0000
                   (ite a!22
                        (bvadd #xffffffffffff0000
                               abi_word_1
                               (bvmul #xffffffffffffffff abi_word_2))
                        #x0000000000000000))))
(let ((a!14 (ite (bvule (bvadd (bvmul #x0000000000060000 a!10)
                               (bvmul #x0000000000060000 a!7)
                               a!13)
                        (bvadd #x00000000002c0000 a!11))
                 #x0000000000000006
                 #x0000000000000000))
      (a!34 (bvmul (ite a!31
                        (bvadd #xffffffffffff0000
                               (bvmul #x0000000000000002 abi_word_0))
                        (bvadd #x0000000000010000
                               (bvmul #xfffffffffffffffe abi_word_0)))
                   (bvadd #x0000000000020000 a!32 a!33))))
(let ((a!15 (ite (bvule a!11
                        (bvadd #x00000000002c0000
                               (bvmul #x0000000000060000 a!10)
                               (bvmul #x0000000000060000 a!7)
                               a!13))
                 a!14
                 (ite a!4 #x0000000000000004 #x0000000000000005)))
      (a!35 (not (= a!34
                    (bvadd #x00000000002c0000
                           a!23
                           a!26
                           (bvmul #xfffffffffff60000 a!28)))))
      (a!38 (not (= a!37
                    (bvadd #xffffffffffd40000
                           a!26
                           (bvmul #xfffffffffff60000 a!28)
                           (bvmul #xffffffffffffffff a!34))))))
(let ((a!16 (ite (= (bvnot (bvor a!1 a!2 a!3)) #x0000000000000000)
                 #x0000000000000007
                 a!15))
      (a!36 (and (bvule (bvadd #x00000000002c0000
                               a!23
                               a!26
                               (bvmul #xfffffffffff60000 a!28))
                        a!34)
                 a!35))
      (a!39 (and (bvule (bvadd #x00000000002c0000 a!34)
                        (bvadd a!23 a!26 (bvmul #xfffffffffff60000 a!28)))
                 a!38)))
(let ((a!40 (ite true
                 (ite (= (bvnot a!20) #x0000000000000000)
                      #x0000000000000007
                      (ite a!36
                           (ite a!31 #x0000000000000005 #x0000000000000004)
                           (ite a!39 #x0000000000000000 #x0000000000000006)))
                 #x0000000000000000)))
  (or (distinct (or false) (or false))
      (and (not (or false)) (distinct (ite true a!16 #x0000000000000000) a!40))
      (distinct (ite true initial_caller_bytes initial_caller_bytes)
                (ite true initial_caller_bytes initial_caller_bytes)))))))))))

(check-sat)
