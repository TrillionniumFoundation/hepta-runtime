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
      (a!25 (or (not (= ((_ extract 63 17) abi_word_0)
                        #b00000000000000000000000000000000000000000000000))
                (bvule #b10000000000000000 ((_ extract 16 0) abi_word_0))))
      (a!26 (or (not (= ((_ extract 63 18) abi_word_1)
                        #b0000000000000000000000000000000000000000000000))
                (bvule #b100000000000000000 ((_ extract 17 0) abi_word_1))))
      (a!27 (or (not (= ((_ extract 63 18) abi_word_2)
                        #b0000000000000000000000000000000000000000000000))
                (bvule #b100000000000000000 ((_ extract 17 0) abi_word_2))))
      (a!29 (not (= ((_ extract 63 16) (bvmul #x0000000000000002 abi_word_0))
                    #x000000000000)))
      (a!33 (ite (or (not (bvule abi_word_1 abi_word_2))
                     (= abi_word_2 abi_word_1))
                 (bvadd abi_word_1 (bvmul #xffffffffffffffff abi_word_2))
                 (bvadd abi_word_2 (bvmul #xffffffffffffffff abi_word_1))))
      (a!38 (ite (or (not (bvule abi_word_1 abi_word_2))
                     (= abi_word_2 abi_word_1))
                 (bvadd ((_ extract 34 0) abi_word_1)
                        (bvmul #b11111111111111111111111111111111111
                               ((_ extract 34 0) abi_word_2)))
                 (bvadd ((_ extract 34 0) abi_word_2)
                        (bvmul #b11111111111111111111111111111111111
                               ((_ extract 34 0) abi_word_1)))))
      (a!47 (ite (or (not (bvule abi_word_1 abi_word_2))
                     (= abi_word_2 abi_word_1))
                 ((_ extract 63 18) abi_word_1)
                 ((_ extract 63 18) abi_word_2)))
      (a!48 (ite (or (not (bvule abi_word_1 abi_word_2))
                     (= abi_word_2 abi_word_1))
                 ((_ extract 17 0) abi_word_1)
                 ((_ extract 17 0) abi_word_2)))
      (a!49 (ite (or (not (bvule abi_word_1 abi_word_2))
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
      (a!28 (bvor (ite (or (not a!25) (= abi_word_0 #x0000000000010000))
                       #xfffffffffffffffe
                       #xffffffffffffffff)
                  (ite (or (not a!26) (= abi_word_1 #x0000000000020000))
                       #xfffffffffffffffe
                       #xffffffffffffffff)
                  (ite (or (not a!27) (= abi_word_2 #x0000000000020000))
                       #xfffffffffffffffe
                       #xffffffffffffffff)))
      (a!30 (or a!29 (= (bvmul #x0002 ((_ extract 15 0) abi_word_0)) #xffff)))
      (a!50 (and (= a!47 #b0000000000000000000000000000000000000000000000)
                 (bvule a!48 #b100000000000000000)
                 (not (= a!49 #x0000000000020000)))))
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
      (a!31 (and (bvule (bvmul #x0000000000000002 abi_word_0)
                        #xfffffffffffffffe)
                 a!30
                 (not (= (bvmul #x0000000000000002 abi_word_0)
                         #x000000000000ffff)))))
(let ((a!9 (= ((_ extract 63 35)
                (bvadd #xfffffffffff90000 (bvmul #x0000000000070000 a!6) a!8))
              #b00000000000000000000000000000))
      (a!17 (bvadd #x0000000000050000
                   (bvmul #x0000000000000005
                          (ite a!16
                               (bvadd #x0000000000000001 a!6)
                               #x0000000000010000))))
      (a!18 (bvadd #x0000000000050000
                   (bvmul #xfffffffffffffffb
                          (ite a!16
                               (bvadd #x0000000000000001 a!6)
                               #x0000000000010000))))
      (a!20 (bvadd #b00000000000000001010000000000000000
                   (bvmul #b00000000000000000000000000000000101
                          (ite a!16
                               (bvadd #b00000000000000000000000000000000001
                                      a!10)
                               #b00000000000000000010000000000000000))))
      (a!21 (bvadd #b00000000000000001010000000000000000
                   (bvmul #b11111111111111111111111111111111011
                          (ite a!16
                               (bvadd #b00000000000000000000000000000000001
                                      a!10)
                               #b00000000000000000010000000000000000))))
      (a!32 (ite a!31
                 (bvadd #xffffffffffff0001
                        (bvmul #x0000000000000002 abi_word_0))
                 (bvadd #x000000000000ffff
                        (bvmul #xfffffffffffffffe abi_word_0))))
      (a!37 (ite a!31
                 (bvadd #b11111111111111111110000000000000001
                        (bvmul #b00000000000000000000000000000000010
                               ((_ extract 34 0) abi_word_0)))
                 (bvadd #b00000000000000000001111111111111111
                        (bvmul #b11111111111111111111111111111111110
                               ((_ extract 34 0) abi_word_0)))))
      (a!44 (ite a!31
                 ((_ extract 63 16)
                   (bvadd #xffffffffffff0001
                          (bvmul #x0000000000000002 abi_word_0)))
                 ((_ extract 63 16)
                   (bvadd #x000000000000ffff
                          (bvmul #xfffffffffffffffe abi_word_0)))))
      (a!45 (ite a!31
                 (bvadd #x0001 (bvmul #x0002 ((_ extract 15 0) abi_word_0)))
                 (bvadd #xffff (bvmul #xfffe ((_ extract 15 0) abi_word_0))))))
(let ((a!13 (and a!9
                 (bvule (bvadd #b11111111111111110010000000000000000
                               (bvmul #b00000000000000001110000000000000000
                                      a!10)
                               a!12)
                        #b10100000000000000000000000000000000)))
      (a!19 (bvadd (bvmul #x0000000000070000
                          (ite a!16
                               (bvadd #x0000000000000001 a!6)
                               #x0000000000010000))
                   (bvmul (bvadd #x0000000000000001 a!7)
                          (ite (bvule abi_word_2 abi_word_1) a!17 a!18))))
      (a!22 (bvadd (bvmul #b00000000000000001110000000000000000
                          (ite a!16
                               (bvadd #b00000000000000000000000000000000001
                                      a!10)
                               #b00000000000000000010000000000000000))
                   (bvmul (bvadd #b00000000000000000000000000000000001 a!11)
                          (ite (bvule abi_word_2 abi_word_1) a!20 a!21))))
      (a!34 (ite (or (not (bvule abi_word_1 abi_word_2))
                     (= abi_word_2 abi_word_1))
                 (bvadd #x000000000004fffb (bvmul #x0000000000000005 a!32))
                 (bvadd #x0000000000050005 (bvmul #xfffffffffffffffb a!32))))
      (a!39 (ite (or (not (bvule abi_word_1 abi_word_2))
                     (= abi_word_2 abi_word_1))
                 (bvadd #b00000000000000001001111111111111011
                        (bvmul #b00000000000000000000000000000000101 a!37))
                 (bvadd #b00000000000000001010000000000000101
                        (bvmul #b11111111111111111111111111111111011 a!37))))
      (a!46 (and (bvule a!32 #xfffffffffffffffe)
                 (or (not (= a!44 #x000000000000)) (= a!45 #xffff))
                 (not (= a!32 #x000000000000ffff)))))
(let ((a!14 (bvnot (bvor (ite (= a!6 #x0000000000000001)
                              #xffffffffffffffff
                              #xfffffffffffffffe)
                         (ite a!13 #xffffffffffffffff #xfffffffffffffffe))))
      (a!23 (or (not (= ((_ extract 63 35) a!19)
                        #b00000000000000000000000000000))
                (bvule #b10100000000000000000000000000000000 a!22)))
      (a!35 (bvmul (ite (= a!33 #x0000000000000000)
                        #x0000000000000000
                        (bvadd #xffffffffffffffff a!33))
                   a!34))
      (a!40 (bvadd #b11111111111111110010000000000000000
                   (bvmul #b00000000000000001110000000000000000 a!37)
                   (bvmul (ite (= a!33 #x0000000000000000)
                               #b00000000000000000000000000000000000
                               (bvadd #b11111111111111111111111111111111111
                                      a!38))
                          a!39)))
      (a!51 (bvadd #x0000000000050000
                   (bvmul #x0000000000000005
                          (ite a!46
                               #x0000000000010000
                               (bvadd #x0000000000000001 a!32)))))
      (a!52 (bvadd #x0000000000050000
                   (bvmul #xfffffffffffffffb
                          (ite a!46
                               #x0000000000010000
                               (bvadd #x0000000000000001 a!32)))))
      (a!55 (bvadd #b00000000000000001010000000000000000
                   (bvmul #b00000000000000000000000000000000101
                          (ite a!46
                               #b00000000000000000010000000000000000
                               (bvadd #b00000000000000000000000000000000001
                                      a!37)))))
      (a!56 (bvadd #b00000000000000001010000000000000000
                   (bvmul #b11111111111111111111111111111111011
                          (ite a!46
                               #b00000000000000000010000000000000000
                               (bvadd #b00000000000000000000000000000000001
                                      a!37))))))
(let ((a!24 (ite (= (bvnot (bvor a!1 a!2 a!3)) #x0000000000000000)
                 #x0000000000000007
                 (ite (= a!14 #x0000000000000000)
                      (ite a!23 #x0000000000000006 #x0000000000000000)
                      (ite (and a!4 a!5) #x0000000000000004 #x0000000000000005))))
      (a!36 (= ((_ extract 63 35)
                 (bvadd #xfffffffffff90000 (bvmul #x0000000000070000 a!32) a!35))
               #b00000000000000000000000000000))
      (a!41 (not (= (bvmul #x0000000000070000 a!32)
                    (bvadd #x0000000500070000 (bvmul #xffffffffffffffff a!35)))))
      (a!53 (ite (or (not (bvule abi_word_1 abi_word_2))
                     (= abi_word_2 abi_word_1))
                 a!51
                 a!52))
      (a!57 (ite (or (not (bvule abi_word_1 abi_word_2))
                     (= abi_word_2 abi_word_1))
                 a!55
                 a!56)))
(let ((a!42 (ite (and (or (not a!36)
                          (bvule #b10100000000000000000000000000000000 a!40))
                      a!41)
                 #xfffffffffffffffe
                 #xffffffffffffffff))
      (a!54 (bvadd (bvmul #x0000000000070000
                          (ite a!46
                               #x0000000000010000
                               (bvadd #x0000000000000001 a!32)))
                   (bvmul (bvadd a!33
                                 (ite a!50
                                      #x0000000000000001
                                      #x0000000000000000))
                          a!53)))
      (a!58 (bvadd (bvmul #b00000000000000001110000000000000000
                          (ite a!46
                               #b00000000000000000010000000000000000
                               (bvadd #b00000000000000000000000000000000001
                                      a!37)))
                   (bvmul (bvadd a!38
                                 (ite a!50
                                      #b00000000000000000000000000000000001
                                      #b00000000000000000000000000000000000))
                          a!57)))
      (a!59 (bvmul #xffffffffffffffff
                   (bvmul (bvadd a!33
                                 (ite a!50
                                      #x0000000000000001
                                      #x0000000000000000))
                          a!53))))
(let ((a!43 (bvnot (bvor (ite (= a!32 #x0000000000000001)
                              #xffffffffffffffff
                              #xfffffffffffffffe)
                         a!42)))
      (a!60 (= (bvmul #x0000000000070000
                      (ite a!46
                           #x0000000000010000
                           (bvadd #x0000000000000001 a!32)))
               (bvadd #x0000000500000000 a!59))))
(let ((a!61 (ite (and (= ((_ extract 63 35) a!54)
                         #b00000000000000000000000000000)
                      (bvule a!58 #b10100000000000000000000000000000000)
                      (not a!60))
                 #x0000000000000000
                 #x0000000000000006)))
(let ((a!62 (ite true
                 (ite (= (bvnot a!28) #x0000000000000000)
                      #x0000000000000007
                      (ite (= a!43 #x0000000000000000)
                           a!61
                           (ite a!31 #x0000000000000005 #x0000000000000004)))
                 #x0000000000000000)))
  (or (distinct (or false) (or false))
      (and (not (or false)) (distinct (ite true a!24 #x0000000000000000) a!62))
      (distinct (ite true initial_caller_bytes initial_caller_bytes)
                (ite true initial_caller_bytes initial_caller_bytes)))))))))))))))

(check-sat)
