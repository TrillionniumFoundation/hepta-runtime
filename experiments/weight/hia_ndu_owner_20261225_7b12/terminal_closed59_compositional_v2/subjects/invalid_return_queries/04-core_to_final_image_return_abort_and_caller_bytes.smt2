(declare-fun initial_rsp () (_ BitVec 64))
(declare-fun initial_caller_bytes () (Array (_ BitVec 64) (_ BitVec 8)))
(declare-fun abi_word_0 () (_ BitVec 64))
(declare-fun abi_word_1 () (_ BitVec 64))
(declare-fun abi_word_2 () (_ BitVec 64))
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
      (a!4 (= ((_ extract 63 17)
                (bvadd #x0000000000000001 (bvmul #x0000000000000002 abi_word_0)))
              #b00000000000000000000000000000000000000000000000))
      (a!5 (bvule (bvadd #b00000000000000001
                         (bvmul #b00000000000000010
                                ((_ extract 16 0) abi_word_0)))
                  #b10000000000000000))
      (a!7 (ite (bvule abi_word_2 abi_word_1)
                (bvadd abi_word_1 (bvmul #xffffffffffffffff abi_word_2))
                (bvadd abi_word_2 (bvmul #xffffffffffffffff abi_word_1))))
      (a!11 (ite (bvule abi_word_2 abi_word_1)
                 (bvadd ((_ extract 34 0) abi_word_1)
                        (bvmul #b11111111111111111111111111111111111
                               ((_ extract 34 0) abi_word_2)))
                 (bvadd ((_ extract 34 0) abi_word_2)
                        (bvmul #b11111111111111111111111111111111111
                               ((_ extract 34 0) abi_word_1)))))
      (a!17 (not (= (ite (bvule abi_word_2 abi_word_1)
                         ((_ extract 63 18) abi_word_1)
                         ((_ extract 63 18) abi_word_2))
                    #b0000000000000000000000000000000000000000000000)))
      (a!27 (or (not (= ((_ extract 63 17) abi_word_0)
                        #b00000000000000000000000000000000000000000000000))
                (bvule #b10000000000000000 ((_ extract 16 0) abi_word_0))))
      (a!28 (or (not (= ((_ extract 63 18) abi_word_1)
                        #b0000000000000000000000000000000000000000000000))
                (bvule #b100000000000000000 ((_ extract 17 0) abi_word_1))))
      (a!29 (or (not (= ((_ extract 63 18) abi_word_2)
                        #b0000000000000000000000000000000000000000000000))
                (bvule #b100000000000000000 ((_ extract 17 0) abi_word_2))))
      (a!31 (not (= ((_ extract 63 16) (bvmul #x0000000000000002 abi_word_0))
                    #x000000000000)))
      (a!35 (ite (or (not (bvule abi_word_1 abi_word_2))
                     (= abi_word_2 abi_word_1))
                 (bvadd abi_word_1 (bvmul #xffffffffffffffff abi_word_2))
                 (bvadd abi_word_2 (bvmul #xffffffffffffffff abi_word_1))))
      (a!40 (ite (or (not (bvule abi_word_1 abi_word_2))
                     (= abi_word_2 abi_word_1))
                 (bvadd ((_ extract 34 0) abi_word_1)
                        (bvmul #b11111111111111111111111111111111111
                               ((_ extract 34 0) abi_word_2)))
                 (bvadd ((_ extract 34 0) abi_word_2)
                        (bvmul #b11111111111111111111111111111111111
                               ((_ extract 34 0) abi_word_1)))))
      (a!49 (ite (or (not (bvule abi_word_1 abi_word_2))
                     (= abi_word_2 abi_word_1))
                 ((_ extract 63 18) abi_word_1)
                 ((_ extract 63 18) abi_word_2)))
      (a!50 (ite (or (not (bvule abi_word_1 abi_word_2))
                     (= abi_word_2 abi_word_1))
                 ((_ extract 17 0) abi_word_1)
                 ((_ extract 17 0) abi_word_2)))
      (a!51 (ite (or (not (bvule abi_word_1 abi_word_2))
                     (= abi_word_2 abi_word_1))
                 abi_word_1
                 abi_word_2)))
(let ((a!6 (ite (and a!4 a!5)
                (bvadd #x000000000000ffff (bvmul #xfffffffffffffffe abi_word_0))
                (bvadd #xffffffffffff0001 (bvmul #x0000000000000002 abi_word_0))))
      (a!10 (ite (and a!4 a!5)
                 (bvadd #b00000000000000000001111111111111111
                        (bvmul #b11111111111111111111111111111111110
                               ((_ extract 34 0) abi_word_0)))
                 (bvadd #b11111111111111111110000000000000001
                        (bvmul #b00000000000000000000000000000000010
                               ((_ extract 34 0) abi_word_0)))))
      (a!15 (ite (and a!4 a!5)
                 (bvadd #b01111111111111111
                        (bvmul #b11111111111111110
                               ((_ extract 16 0) abi_word_0)))
                 (bvadd #b10000000000000001
                        (bvmul #b00000000000000010
                               ((_ extract 16 0) abi_word_0)))))
      (a!18 (or a!17
                (bvule #b100000000000000000
                       (ite (bvule abi_word_2 abi_word_1)
                            ((_ extract 17 0) abi_word_1)
                            ((_ extract 17 0) abi_word_2)))))
      (a!30 (bvor (ite (or (not a!27) (= abi_word_0 #x0000000000010000))
                       #xfffffffffffffffe
                       #xffffffffffffffff)
                  (ite (or (not a!28) (= abi_word_1 #x0000000000020000))
                       #xfffffffffffffffe
                       #xffffffffffffffff)
                  (ite (or (not a!29) (= abi_word_2 #x0000000000020000))
                       #xfffffffffffffffe
                       #xffffffffffffffff)))
      (a!32 (or a!31 (= (bvmul #x0002 ((_ extract 15 0) abi_word_0)) #xffff)))
      (a!52 (and (= a!49 #b0000000000000000000000000000000000000000000000)
                 (bvule a!50 #b100000000000000000)
                 (not (= a!51 #x0000000000020000)))))
(let ((a!8 (bvmul (ite (= a!7 #x0000000000000000)
                       #x0000000000000000
                       (bvadd #xffffffffffffffff a!7))
                  (ite (bvule abi_word_2 abi_word_1)
                       (bvadd #x000000000004fffb (bvmul #x0000000000000005 a!6))
                       (bvadd #x0000000000050005 (bvmul #xfffffffffffffffb a!6)))))
      (a!12 (bvmul (ite (= a!7 #x0000000000000000)
                        #b00000000000000000000000000000000000
                        (bvadd #b11111111111111111111111111111111111 a!11))
                   (ite (bvule abi_word_2 abi_word_1)
                        (bvadd #b00000000000000001001111111111111011
                               (bvmul #b00000000000000000000000000000000101
                                      a!10))
                        (bvadd #b00000000000000001010000000000000101
                               (bvmul #b11111111111111111111111111111111011
                                      a!10)))))
      (a!16 (and (= ((_ extract 63 17) (bvadd #x0000000000000001 a!6))
                    #b00000000000000000000000000000000000000000000000)
                 (bvule (bvadd #b00000000000000001 a!15) #b10000000000000000)))
      (a!33 (and (bvule (bvmul #x0000000000000002 abi_word_0)
                        #xfffffffffffffffe)
                 a!32
                 (not (= (bvmul #x0000000000000002 abi_word_0)
                         #x000000000000ffff)))))
(let ((a!9 (= ((_ extract 63 35)
                (bvadd #xfffffffffff90000 (bvmul #x0000000000070000 a!6) a!8))
              #b00000000000000000000000000000))
      (a!19 (bvadd #x0000000000050000
                   (bvmul #x0000000000000005
                          (ite a!16
                               (bvadd #x0000000000000001 a!6)
                               #x0000000000010000))))
      (a!20 (bvadd #x0000000000050000
                   (bvmul #xfffffffffffffffb
                          (ite a!16
                               (bvadd #x0000000000000001 a!6)
                               #x0000000000010000))))
      (a!22 (bvadd #b00000000000000001010000000000000000
                   (bvmul #b00000000000000000000000000000000101
                          (ite a!16
                               (bvadd #b00000000000000000000000000000000001
                                      a!10)
                               #b00000000000000000010000000000000000))))
      (a!23 (bvadd #b00000000000000001010000000000000000
                   (bvmul #b11111111111111111111111111111111011
                          (ite a!16
                               (bvadd #b00000000000000000000000000000000001
                                      a!10)
                               #b00000000000000000010000000000000000))))
      (a!34 (ite a!33
                 (bvadd #xffffffffffff0001
                        (bvmul #x0000000000000002 abi_word_0))
                 (bvadd #x000000000000ffff
                        (bvmul #xfffffffffffffffe abi_word_0))))
      (a!39 (ite a!33
                 (bvadd #b11111111111111111110000000000000001
                        (bvmul #b00000000000000000000000000000000010
                               ((_ extract 34 0) abi_word_0)))
                 (bvadd #b00000000000000000001111111111111111
                        (bvmul #b11111111111111111111111111111111110
                               ((_ extract 34 0) abi_word_0)))))
      (a!46 (ite a!33
                 ((_ extract 63 16)
                   (bvadd #xffffffffffff0001
                          (bvmul #x0000000000000002 abi_word_0)))
                 ((_ extract 63 16)
                   (bvadd #x000000000000ffff
                          (bvmul #xfffffffffffffffe abi_word_0)))))
      (a!47 (ite a!33
                 (bvadd #x0001 (bvmul #x0002 ((_ extract 15 0) abi_word_0)))
                 (bvadd #xffff (bvmul #xfffe ((_ extract 15 0) abi_word_0))))))
(let ((a!13 (and a!9
                 (bvule (bvadd #b11111111111111110010000000000000000
                               (bvmul #b00000000000000001110000000000000000
                                      a!10)
                               a!12)
                        #b10100000000000000000000000000000000)))
      (a!21 (bvadd (bvmul #x0000000000070000
                          (ite a!16
                               (bvadd #x0000000000000001 a!6)
                               #x0000000000010000))
                   (bvmul (bvadd a!7
                                 (ite a!18
                                      #x0000000000000000
                                      #x0000000000000001))
                          (ite (bvule abi_word_2 abi_word_1) a!19 a!20))))
      (a!24 (bvadd (bvmul #b00000000000000001110000000000000000
                          (ite a!16
                               (bvadd #b00000000000000000000000000000000001
                                      a!10)
                               #b00000000000000000010000000000000000))
                   (bvmul (bvadd a!11
                                 (ite a!18
                                      #b00000000000000000000000000000000000
                                      #b00000000000000000000000000000000001))
                          (ite (bvule abi_word_2 abi_word_1) a!22 a!23))))
      (a!36 (ite (or (not (bvule abi_word_1 abi_word_2))
                     (= abi_word_2 abi_word_1))
                 (bvadd #x000000000004fffb (bvmul #x0000000000000005 a!34))
                 (bvadd #x0000000000050005 (bvmul #xfffffffffffffffb a!34))))
      (a!41 (ite (or (not (bvule abi_word_1 abi_word_2))
                     (= abi_word_2 abi_word_1))
                 (bvadd #b00000000000000001001111111111111011
                        (bvmul #b00000000000000000000000000000000101 a!39))
                 (bvadd #b00000000000000001010000000000000101
                        (bvmul #b11111111111111111111111111111111011 a!39))))
      (a!48 (and (bvule a!34 #xfffffffffffffffe)
                 (or (not (= a!46 #x000000000000)) (= a!47 #xffff))
                 (not (= a!34 #x000000000000ffff)))))
(let ((a!14 (bvnot (bvor (ite (= a!6 #x0000000000000001)
                              #xffffffffffffffff
                              #xfffffffffffffffe)
                         (ite a!13 #xffffffffffffffff #xfffffffffffffffe))))
      (a!25 (or (not (= ((_ extract 63 35) a!21)
                        #b00000000000000000000000000000))
                (bvule #b10100000000000000000000000000000000 a!24)))
      (a!37 (bvmul (ite (= a!35 #x0000000000000000)
                        #x0000000000000000
                        (bvadd #xffffffffffffffff a!35))
                   a!36))
      (a!42 (bvadd #b11111111111111110010000000000000000
                   (bvmul #b00000000000000001110000000000000000 a!39)
                   (bvmul (ite (= a!35 #x0000000000000000)
                               #b00000000000000000000000000000000000
                               (bvadd #b11111111111111111111111111111111111
                                      a!40))
                          a!41)))
      (a!53 (bvadd #x0000000000050000
                   (bvmul #x0000000000000005
                          (ite a!48
                               #x0000000000010000
                               (bvadd #x0000000000000001 a!34)))))
      (a!54 (bvadd #x0000000000050000
                   (bvmul #xfffffffffffffffb
                          (ite a!48
                               #x0000000000010000
                               (bvadd #x0000000000000001 a!34)))))
      (a!57 (bvadd #b00000000000000001010000000000000000
                   (bvmul #b00000000000000000000000000000000101
                          (ite a!48
                               #b00000000000000000010000000000000000
                               (bvadd #b00000000000000000000000000000000001
                                      a!39)))))
      (a!58 (bvadd #b00000000000000001010000000000000000
                   (bvmul #b11111111111111111111111111111111011
                          (ite a!48
                               #b00000000000000000010000000000000000
                               (bvadd #b00000000000000000000000000000000001
                                      a!39))))))
(let ((a!26 (ite (= (bvnot (bvor a!1 a!2 a!3)) #x0000000000000000)
                 #x0000000000000000
                 (ite (= a!14 #x0000000000000000)
                      (ite a!25 #x0000000000000006 #x0000000000000000)
                      (ite (and a!4 a!5) #x0000000000000004 #x0000000000000005))))
      (a!38 (= ((_ extract 63 35)
                 (bvadd #xfffffffffff90000 (bvmul #x0000000000070000 a!34) a!37))
               #b00000000000000000000000000000))
      (a!43 (not (= (bvmul #x0000000000070000 a!34)
                    (bvadd #x0000000500070000 (bvmul #xffffffffffffffff a!37)))))
      (a!55 (ite (or (not (bvule abi_word_1 abi_word_2))
                     (= abi_word_2 abi_word_1))
                 a!53
                 a!54))
      (a!59 (ite (or (not (bvule abi_word_1 abi_word_2))
                     (= abi_word_2 abi_word_1))
                 a!57
                 a!58)))
(let ((a!44 (ite (and (or (not a!38)
                          (bvule #b10100000000000000000000000000000000 a!42))
                      a!43)
                 #xfffffffffffffffe
                 #xffffffffffffffff))
      (a!56 (bvadd (bvmul #x0000000000070000
                          (ite a!48
                               #x0000000000010000
                               (bvadd #x0000000000000001 a!34)))
                   (bvmul (bvadd a!35
                                 (ite a!52
                                      #x0000000000000001
                                      #x0000000000000000))
                          a!55)))
      (a!60 (bvadd (bvmul #b00000000000000001110000000000000000
                          (ite a!48
                               #b00000000000000000010000000000000000
                               (bvadd #b00000000000000000000000000000000001
                                      a!39)))
                   (bvmul (bvadd a!40
                                 (ite a!52
                                      #b00000000000000000000000000000000001
                                      #b00000000000000000000000000000000000))
                          a!59)))
      (a!61 (bvmul #xffffffffffffffff
                   (bvmul (bvadd a!35
                                 (ite a!52
                                      #x0000000000000001
                                      #x0000000000000000))
                          a!55))))
(let ((a!45 (bvnot (bvor (ite (= a!34 #x0000000000000001)
                              #xffffffffffffffff
                              #xfffffffffffffffe)
                         a!44)))
      (a!62 (= (bvmul #x0000000000070000
                      (ite a!48
                           #x0000000000010000
                           (bvadd #x0000000000000001 a!34)))
               (bvadd #x0000000500000000 a!61))))
(let ((a!63 (ite (and (= ((_ extract 63 35) a!56)
                         #b00000000000000000000000000000)
                      (bvule a!60 #b10100000000000000000000000000000000)
                      (not a!62))
                 #x0000000000000000
                 #x0000000000000006)))
(let ((a!64 (ite true
                 (ite (= (bvnot a!30) #x0000000000000000)
                      #x0000000000000007
                      (ite (= a!45 #x0000000000000000)
                           a!63
                           (ite a!33 #x0000000000000005 #x0000000000000004)))
                 #x0000000000000000)))
  (or (distinct (or false) (or false))
      (and (not (or false)) (distinct (ite true a!26 #x0000000000000000) a!64))
      (distinct (ite true initial_caller_bytes initial_caller_bytes)
                (ite true initial_caller_bytes initial_caller_bytes)))))))))))))))

(check-sat)
