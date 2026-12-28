(declare-fun initial_rsp () (_ BitVec 64))
(declare-fun native_register_15 () (_ BitVec 64))
(declare-fun native_register_14 () (_ BitVec 64))
(declare-fun native_register_13 () (_ BitVec 64))
(declare-fun native_register_12 () (_ BitVec 64))
(declare-fun native_register_5 () (_ BitVec 64))
(declare-fun native_register_3 () (_ BitVec 64))
(declare-fun abi_word_0 () (_ BitVec 64))
(declare-fun abi_word_2 () (_ BitVec 64))
(declare-fun abi_word_1 () (_ BitVec 64))
(assert (bvuge initial_rsp #x0000000000004000))
(assert (bvule initial_rsp #xfffffffffffffff0))
(assert (= (bvand initial_rsp #x000000000000000f) #x0000000000000008))
(assert (let ((a!1 (and true
                (distinct (bvand (bvadd #xffffffffffffffd8 initial_rsp)
                                 #x000000000000000f)
                          #x0000000000000000)))
      (a!2 (not (and (= ((_ extract 63 62) abi_word_2) #b00)
                     (bvule ((_ extract 61 0) abi_word_2)
                            #b11111111100000000000000000000000000000000000000000000000000000)
                     (not (= abi_word_2 #x3fe0000000000000)))))
      (a!3 (or (not (= ((_ extract 63 62) abi_word_1) #b00))
               (bvule #b11111111100000000000000000000000000000000000000000000000000000
                      ((_ extract 61 0) abi_word_1))))
      (a!5 (or (not (= ((_ extract 63 3) abi_word_0)
                       #b0000000000000000000000000000000000000000000000000000000000000))
               (bvule #b100 ((_ extract 2 0) abi_word_0))))
      (a!6 (not (or (not (bvule abi_word_2 abi_word_1))
                    (= abi_word_1 abi_word_2))))
      (a!7 (or (not (= ((_ extract 63 62) abi_word_1) #b00))
               (bvule #b11111111110000000000000000000000000000000000000000000000000000
                      ((_ extract 61 0) abi_word_1))))
      (a!9 (or (not (= ((_ extract 63 62) abi_word_2) #b00))
               (bvule #b11111111110000000000000000000000000000000000000000000000000000
                      ((_ extract 61 0) abi_word_2))))
      (a!12 (or (not (= ((_ extract 63 3) abi_word_0)
                        #b0000000000000000000000000000000000000000000000000000000000000))
                (bvule #b101 ((_ extract 2 0) abi_word_0))))
      (a!13 (not (and (= (bvadd #x0000000000000008 initial_rsp)
                         (bvadd initial_rsp #x0000000000000008))
                      (= native_register_3 native_register_3)
                      (= native_register_5 native_register_5)
                      (= native_register_12 native_register_12)
                      (= native_register_13 native_register_13)
                      (= native_register_14 native_register_14)
                      (= native_register_15 native_register_15)))))
(let ((a!4 (not (and a!3 (not (= abi_word_1 #x3fe0000000000000)))))
      (a!8 (bvor (ite (or (not a!7) (= abi_word_1 #x3ff0000000000000))
                      #x0000000000000001
                      #x0000000000000000)
                 (ite (= abi_word_1 #x8000000000000000)
                      #x0000000000000001
                      #x0000000000000000)))
      (a!10 (bvor (ite (or (not a!9) (= abi_word_2 #x3ff0000000000000))
                       #x0000000000000001
                       #x0000000000000000)
                  (ite (= abi_word_2 #x8000000000000000)
                       #x0000000000000001
                       #x0000000000000000))))
(let ((a!11 (= (bvnot (bvor (bvnot a!8) (bvnot a!10))) #x0000000000000000)))
(let ((a!14 (and (not (= abi_word_1 #x8000000000000000))
                 (not (= abi_word_2 #x8000000000000000))
                 a!2
                 a!4
                 (not a!5)
                 a!6
                 a!11
                 (not (or (not a!12) (= abi_word_0 #x0000000000000005)))
                 a!13))
      (a!15 (and (not (= abi_word_1 #x8000000000000000))
                 (not (= abi_word_2 #x8000000000000000))
                 a!2
                 a!4
                 (not a!5)
                 a!6
                 (not a!11)
                 (not (or (not a!12) (= abi_word_0 #x0000000000000005)))
                 a!13))
      (a!16 (and (not (= abi_word_1 #x8000000000000000))
                 (not (= abi_word_2 #x8000000000000000))
                 a!2
                 a!4
                 (not a!5)
                 (or (not (bvule abi_word_2 abi_word_1))
                     (= abi_word_1 abi_word_2))
                 a!11
                 (not (or (not a!12) (= abi_word_0 #x0000000000000005)))
                 a!13))
      (a!17 (and (not (= abi_word_1 #x8000000000000000))
                 (not (= abi_word_2 #x8000000000000000))
                 a!2
                 a!4
                 (not a!5)
                 (or (not (bvule abi_word_2 abi_word_1))
                     (= abi_word_1 abi_word_2))
                 a!11
                 (or (not a!12) (= abi_word_0 #x0000000000000005))
                 a!13))
      (a!18 (and (not (= abi_word_1 #x8000000000000000))
                 (not (= abi_word_2 #x8000000000000000))
                 a!2
                 a!4
                 (not a!5)
                 (or (not (bvule abi_word_2 abi_word_1))
                     (= abi_word_1 abi_word_2))
                 (not a!11)
                 (not (or (not a!12) (= abi_word_0 #x0000000000000005)))
                 a!13))
      (a!19 (and (not (= abi_word_1 #x8000000000000000))
                 (not (= abi_word_2 #x8000000000000000))
                 a!2
                 a!4
                 (not a!5)
                 (or (not (bvule abi_word_2 abi_word_1))
                     (= abi_word_1 abi_word_2))
                 (not a!11)
                 (or (not a!12) (= abi_word_0 #x0000000000000005))
                 a!13))
      (a!20 (and (not (= abi_word_1 #x8000000000000000))
                 (not (= abi_word_2 #x8000000000000000))
                 a!2
                 a!4
                 a!5
                 a!6
                 a!11
                 (not (or (not a!12) (= abi_word_0 #x0000000000000005)))
                 a!13))
      (a!21 (and (not (= abi_word_1 #x8000000000000000))
                 (not (= abi_word_2 #x8000000000000000))
                 a!2
                 a!4
                 a!5
                 a!6
                 (not a!11)
                 (not (or (not a!12) (= abi_word_0 #x0000000000000005)))
                 a!13))
      (a!22 (and (not (= abi_word_1 #x8000000000000000))
                 (not (= abi_word_2 #x8000000000000000))
                 a!2
                 a!4
                 a!5
                 (or (not (bvule abi_word_2 abi_word_1))
                     (= abi_word_1 abi_word_2))
                 a!11
                 (not (or (not a!12) (= abi_word_0 #x0000000000000005)))
                 a!13))
      (a!23 (and (not (= abi_word_1 #x8000000000000000))
                 (not (= abi_word_2 #x8000000000000000))
                 a!2
                 a!4
                 a!5
                 (or (not (bvule abi_word_2 abi_word_1))
                     (= abi_word_1 abi_word_2))
                 a!11
                 (or (not a!12) (= abi_word_0 #x0000000000000005))
                 a!13))
      (a!24 (and (not (= abi_word_1 #x8000000000000000))
                 (not (= abi_word_2 #x8000000000000000))
                 a!2
                 a!4
                 a!5
                 (or (not (bvule abi_word_2 abi_word_1))
                     (= abi_word_1 abi_word_2))
                 (not a!11)
                 (not (or (not a!12) (= abi_word_0 #x0000000000000005)))
                 a!13))
      (a!25 (and (not (= abi_word_1 #x8000000000000000))
                 (not (= abi_word_2 #x8000000000000000))
                 a!2
                 a!4
                 a!5
                 (or (not (bvule abi_word_2 abi_word_1))
                     (= abi_word_1 abi_word_2))
                 (not a!11)
                 (or (not a!12) (= abi_word_0 #x0000000000000005))
                 a!13))
      (a!26 (and (not (= abi_word_1 #x8000000000000000))
                 (not (= abi_word_2 #x8000000000000000))
                 a!2
                 a!3
                 (not (= abi_word_1 #x3fe0000000000000))
                 (not a!5)
                 a!6
                 a!11
                 (not (or (not a!12) (= abi_word_0 #x0000000000000005)))
                 a!13))
      (a!27 (and (not (= abi_word_1 #x8000000000000000))
                 (not (= abi_word_2 #x8000000000000000))
                 a!2
                 a!3
                 (not (= abi_word_1 #x3fe0000000000000))
                 (not a!5)
                 a!6
                 (not a!11)
                 (not (or (not a!12) (= abi_word_0 #x0000000000000005)))
                 a!13))
      (a!28 (and (not (= abi_word_1 #x8000000000000000))
                 (not (= abi_word_2 #x8000000000000000))
                 a!2
                 a!3
                 (not (= abi_word_1 #x3fe0000000000000))
                 (not a!5)
                 (or (not (bvule abi_word_2 abi_word_1))
                     (= abi_word_1 abi_word_2))
                 a!11
                 (not (or (not a!12) (= abi_word_0 #x0000000000000005)))
                 a!13))
      (a!29 (and (not (= abi_word_1 #x8000000000000000))
                 (not (= abi_word_2 #x8000000000000000))
                 a!2
                 a!3
                 (not (= abi_word_1 #x3fe0000000000000))
                 (not a!5)
                 (or (not (bvule abi_word_2 abi_word_1))
                     (= abi_word_1 abi_word_2))
                 a!11
                 (or (not a!12) (= abi_word_0 #x0000000000000005))
                 a!13))
      (a!30 (and (not (= abi_word_1 #x8000000000000000))
                 (not (= abi_word_2 #x8000000000000000))
                 a!2
                 a!3
                 (not (= abi_word_1 #x3fe0000000000000))
                 (not a!5)
                 (or (not (bvule abi_word_2 abi_word_1))
                     (= abi_word_1 abi_word_2))
                 (not a!11)
                 (not (or (not a!12) (= abi_word_0 #x0000000000000005)))
                 a!13))
      (a!31 (and (not (= abi_word_1 #x8000000000000000))
                 (not (= abi_word_2 #x8000000000000000))
                 a!2
                 a!3
                 (not (= abi_word_1 #x3fe0000000000000))
                 (not a!5)
                 (or (not (bvule abi_word_2 abi_word_1))
                     (= abi_word_1 abi_word_2))
                 (not a!11)
                 (or (not a!12) (= abi_word_0 #x0000000000000005))
                 a!13))
      (a!32 (and (not (= abi_word_1 #x8000000000000000))
                 (not (= abi_word_2 #x8000000000000000))
                 a!2
                 a!3
                 (not (= abi_word_1 #x3fe0000000000000))
                 a!5
                 a!6
                 a!11
                 (not (or (not a!12) (= abi_word_0 #x0000000000000005)))
                 a!13))
      (a!33 (and (not (= abi_word_1 #x8000000000000000))
                 (not (= abi_word_2 #x8000000000000000))
                 a!2
                 a!3
                 (not (= abi_word_1 #x3fe0000000000000))
                 a!5
                 a!6
                 (not a!11)
                 (not (or (not a!12) (= abi_word_0 #x0000000000000005)))
                 a!13))
      (a!34 (and (not (= abi_word_1 #x8000000000000000))
                 (not (= abi_word_2 #x8000000000000000))
                 a!2
                 a!3
                 (not (= abi_word_1 #x3fe0000000000000))
                 a!5
                 (or (not (bvule abi_word_2 abi_word_1))
                     (= abi_word_1 abi_word_2))
                 a!11
                 (not (or (not a!12) (= abi_word_0 #x0000000000000005)))
                 a!13))
      (a!35 (and (not (= abi_word_1 #x8000000000000000))
                 (not (= abi_word_2 #x8000000000000000))
                 a!2
                 a!3
                 (not (= abi_word_1 #x3fe0000000000000))
                 a!5
                 (or (not (bvule abi_word_2 abi_word_1))
                     (= abi_word_1 abi_word_2))
                 a!11
                 (or (not a!12) (= abi_word_0 #x0000000000000005))
                 a!13))
      (a!36 (and (not (= abi_word_1 #x8000000000000000))
                 (not (= abi_word_2 #x8000000000000000))
                 a!2
                 a!3
                 (not (= abi_word_1 #x3fe0000000000000))
                 a!5
                 (or (not (bvule abi_word_2 abi_word_1))
                     (= abi_word_1 abi_word_2))
                 (not a!11)
                 (not (or (not a!12) (= abi_word_0 #x0000000000000005)))
                 a!13))
      (a!37 (and (not (= abi_word_1 #x8000000000000000))
                 (not (= abi_word_2 #x8000000000000000))
                 a!2
                 a!3
                 (not (= abi_word_1 #x3fe0000000000000))
                 a!5
                 (or (not (bvule abi_word_2 abi_word_1))
                     (= abi_word_1 abi_word_2))
                 (not a!11)
                 (or (not a!12) (= abi_word_0 #x0000000000000005))
                 a!13))
      (a!38 (and (not (= abi_word_1 #x8000000000000000))
                 (not (= abi_word_2 #x8000000000000000))
                 (= ((_ extract 63 62) abi_word_2) #b00)
                 (bvule ((_ extract 61 0) abi_word_2)
                        #b11111111100000000000000000000000000000000000000000000000000000)
                 (not (= abi_word_2 #x3fe0000000000000))
                 a!4
                 (not a!5)
                 a!6
                 a!11
                 (not (or (not a!12) (= abi_word_0 #x0000000000000005)))
                 a!13))
      (a!39 (and (not (= abi_word_1 #x8000000000000000))
                 (not (= abi_word_2 #x8000000000000000))
                 (= ((_ extract 63 62) abi_word_2) #b00)
                 (bvule ((_ extract 61 0) abi_word_2)
                        #b11111111100000000000000000000000000000000000000000000000000000)
                 (not (= abi_word_2 #x3fe0000000000000))
                 a!4
                 (not a!5)
                 a!6
                 (not a!11)
                 (not (or (not a!12) (= abi_word_0 #x0000000000000005)))
                 a!13))
      (a!40 (and (not (= abi_word_1 #x8000000000000000))
                 (not (= abi_word_2 #x8000000000000000))
                 (= ((_ extract 63 62) abi_word_2) #b00)
                 (bvule ((_ extract 61 0) abi_word_2)
                        #b11111111100000000000000000000000000000000000000000000000000000)
                 (not (= abi_word_2 #x3fe0000000000000))
                 a!4
                 (not a!5)
                 (or (not (bvule abi_word_2 abi_word_1))
                     (= abi_word_1 abi_word_2))
                 a!11
                 (not (or (not a!12) (= abi_word_0 #x0000000000000005)))
                 a!13))
      (a!41 (and (not (= abi_word_1 #x8000000000000000))
                 (not (= abi_word_2 #x8000000000000000))
                 (= ((_ extract 63 62) abi_word_2) #b00)
                 (bvule ((_ extract 61 0) abi_word_2)
                        #b11111111100000000000000000000000000000000000000000000000000000)
                 (not (= abi_word_2 #x3fe0000000000000))
                 a!4
                 (not a!5)
                 (or (not (bvule abi_word_2 abi_word_1))
                     (= abi_word_1 abi_word_2))
                 a!11
                 (or (not a!12) (= abi_word_0 #x0000000000000005))
                 a!13))
      (a!42 (and (not (= abi_word_1 #x8000000000000000))
                 (not (= abi_word_2 #x8000000000000000))
                 (= ((_ extract 63 62) abi_word_2) #b00)
                 (bvule ((_ extract 61 0) abi_word_2)
                        #b11111111100000000000000000000000000000000000000000000000000000)
                 (not (= abi_word_2 #x3fe0000000000000))
                 a!4
                 (not a!5)
                 (or (not (bvule abi_word_2 abi_word_1))
                     (= abi_word_1 abi_word_2))
                 (not a!11)
                 (not (or (not a!12) (= abi_word_0 #x0000000000000005)))
                 a!13))
      (a!43 (and (not (= abi_word_1 #x8000000000000000))
                 (not (= abi_word_2 #x8000000000000000))
                 (= ((_ extract 63 62) abi_word_2) #b00)
                 (bvule ((_ extract 61 0) abi_word_2)
                        #b11111111100000000000000000000000000000000000000000000000000000)
                 (not (= abi_word_2 #x3fe0000000000000))
                 a!4
                 (not a!5)
                 (or (not (bvule abi_word_2 abi_word_1))
                     (= abi_word_1 abi_word_2))
                 (not a!11)
                 (or (not a!12) (= abi_word_0 #x0000000000000005))
                 a!13))
      (a!44 (and (not (= abi_word_1 #x8000000000000000))
                 (not (= abi_word_2 #x8000000000000000))
                 (= ((_ extract 63 62) abi_word_2) #b00)
                 (bvule ((_ extract 61 0) abi_word_2)
                        #b11111111100000000000000000000000000000000000000000000000000000)
                 (not (= abi_word_2 #x3fe0000000000000))
                 a!4
                 a!5
                 a!6
                 a!11
                 (not (or (not a!12) (= abi_word_0 #x0000000000000005)))
                 a!13))
      (a!45 (and (not (= abi_word_1 #x8000000000000000))
                 (not (= abi_word_2 #x8000000000000000))
                 (= ((_ extract 63 62) abi_word_2) #b00)
                 (bvule ((_ extract 61 0) abi_word_2)
                        #b11111111100000000000000000000000000000000000000000000000000000)
                 (not (= abi_word_2 #x3fe0000000000000))
                 a!4
                 a!5
                 a!6
                 (not a!11)
                 (not (or (not a!12) (= abi_word_0 #x0000000000000005)))
                 a!13))
      (a!46 (and (not (= abi_word_1 #x8000000000000000))
                 (not (= abi_word_2 #x8000000000000000))
                 (= ((_ extract 63 62) abi_word_2) #b00)
                 (bvule ((_ extract 61 0) abi_word_2)
                        #b11111111100000000000000000000000000000000000000000000000000000)
                 (not (= abi_word_2 #x3fe0000000000000))
                 a!4
                 a!5
                 (or (not (bvule abi_word_2 abi_word_1))
                     (= abi_word_1 abi_word_2))
                 a!11
                 (not (or (not a!12) (= abi_word_0 #x0000000000000005)))
                 a!13))
      (a!47 (and (not (= abi_word_1 #x8000000000000000))
                 (not (= abi_word_2 #x8000000000000000))
                 (= ((_ extract 63 62) abi_word_2) #b00)
                 (bvule ((_ extract 61 0) abi_word_2)
                        #b11111111100000000000000000000000000000000000000000000000000000)
                 (not (= abi_word_2 #x3fe0000000000000))
                 a!4
                 a!5
                 (or (not (bvule abi_word_2 abi_word_1))
                     (= abi_word_1 abi_word_2))
                 a!11
                 (or (not a!12) (= abi_word_0 #x0000000000000005))
                 a!13))
      (a!48 (and (not (= abi_word_1 #x8000000000000000))
                 (not (= abi_word_2 #x8000000000000000))
                 (= ((_ extract 63 62) abi_word_2) #b00)
                 (bvule ((_ extract 61 0) abi_word_2)
                        #b11111111100000000000000000000000000000000000000000000000000000)
                 (not (= abi_word_2 #x3fe0000000000000))
                 a!4
                 a!5
                 (or (not (bvule abi_word_2 abi_word_1))
                     (= abi_word_1 abi_word_2))
                 (not a!11)
                 (not (or (not a!12) (= abi_word_0 #x0000000000000005)))
                 a!13))
      (a!49 (and (not (= abi_word_1 #x8000000000000000))
                 (not (= abi_word_2 #x8000000000000000))
                 (= ((_ extract 63 62) abi_word_2) #b00)
                 (bvule ((_ extract 61 0) abi_word_2)
                        #b11111111100000000000000000000000000000000000000000000000000000)
                 (not (= abi_word_2 #x3fe0000000000000))
                 a!4
                 a!5
                 (or (not (bvule abi_word_2 abi_word_1))
                     (= abi_word_1 abi_word_2))
                 (not a!11)
                 (or (not a!12) (= abi_word_0 #x0000000000000005))
                 a!13))
      (a!50 (and (not (= abi_word_1 #x8000000000000000))
                 (not (= abi_word_2 #x8000000000000000))
                 (= ((_ extract 63 62) abi_word_2) #b00)
                 (bvule ((_ extract 61 0) abi_word_2)
                        #b11111111100000000000000000000000000000000000000000000000000000)
                 (not (= abi_word_2 #x3fe0000000000000))
                 a!3
                 (not (= abi_word_1 #x3fe0000000000000))
                 (not a!5)
                 a!6
                 a!11
                 (not (or (not a!12) (= abi_word_0 #x0000000000000005)))
                 a!13))
      (a!51 (and (not (= abi_word_1 #x8000000000000000))
                 (not (= abi_word_2 #x8000000000000000))
                 (= ((_ extract 63 62) abi_word_2) #b00)
                 (bvule ((_ extract 61 0) abi_word_2)
                        #b11111111100000000000000000000000000000000000000000000000000000)
                 (not (= abi_word_2 #x3fe0000000000000))
                 a!3
                 (not (= abi_word_1 #x3fe0000000000000))
                 (not a!5)
                 a!6
                 (not a!11)
                 (not (or (not a!12) (= abi_word_0 #x0000000000000005)))
                 a!13))
      (a!52 (and (not (= abi_word_1 #x8000000000000000))
                 (not (= abi_word_2 #x8000000000000000))
                 (= ((_ extract 63 62) abi_word_2) #b00)
                 (bvule ((_ extract 61 0) abi_word_2)
                        #b11111111100000000000000000000000000000000000000000000000000000)
                 (not (= abi_word_2 #x3fe0000000000000))
                 a!3
                 (not (= abi_word_1 #x3fe0000000000000))
                 (not a!5)
                 (or (not (bvule abi_word_2 abi_word_1))
                     (= abi_word_1 abi_word_2))
                 a!11
                 (not (or (not a!12) (= abi_word_0 #x0000000000000005)))
                 a!13))
      (a!53 (and (not (= abi_word_1 #x8000000000000000))
                 (not (= abi_word_2 #x8000000000000000))
                 (= ((_ extract 63 62) abi_word_2) #b00)
                 (bvule ((_ extract 61 0) abi_word_2)
                        #b11111111100000000000000000000000000000000000000000000000000000)
                 (not (= abi_word_2 #x3fe0000000000000))
                 a!3
                 (not (= abi_word_1 #x3fe0000000000000))
                 (not a!5)
                 (or (not (bvule abi_word_2 abi_word_1))
                     (= abi_word_1 abi_word_2))
                 a!11
                 (or (not a!12) (= abi_word_0 #x0000000000000005))
                 a!13))
      (a!54 (and (not (= abi_word_1 #x8000000000000000))
                 (not (= abi_word_2 #x8000000000000000))
                 (= ((_ extract 63 62) abi_word_2) #b00)
                 (bvule ((_ extract 61 0) abi_word_2)
                        #b11111111100000000000000000000000000000000000000000000000000000)
                 (not (= abi_word_2 #x3fe0000000000000))
                 a!3
                 (not (= abi_word_1 #x3fe0000000000000))
                 (not a!5)
                 (or (not (bvule abi_word_2 abi_word_1))
                     (= abi_word_1 abi_word_2))
                 (not a!11)
                 (not (or (not a!12) (= abi_word_0 #x0000000000000005)))
                 a!13))
      (a!55 (and (not (= abi_word_1 #x8000000000000000))
                 (not (= abi_word_2 #x8000000000000000))
                 (= ((_ extract 63 62) abi_word_2) #b00)
                 (bvule ((_ extract 61 0) abi_word_2)
                        #b11111111100000000000000000000000000000000000000000000000000000)
                 (not (= abi_word_2 #x3fe0000000000000))
                 a!3
                 (not (= abi_word_1 #x3fe0000000000000))
                 (not a!5)
                 (or (not (bvule abi_word_2 abi_word_1))
                     (= abi_word_1 abi_word_2))
                 (not a!11)
                 (or (not a!12) (= abi_word_0 #x0000000000000005))
                 a!13))
      (a!56 (and (not (= abi_word_1 #x8000000000000000))
                 (not (= abi_word_2 #x8000000000000000))
                 (= ((_ extract 63 62) abi_word_2) #b00)
                 (bvule ((_ extract 61 0) abi_word_2)
                        #b11111111100000000000000000000000000000000000000000000000000000)
                 (not (= abi_word_2 #x3fe0000000000000))
                 a!3
                 (not (= abi_word_1 #x3fe0000000000000))
                 a!5
                 a!6
                 a!11
                 (not (or (not a!12) (= abi_word_0 #x0000000000000005)))
                 a!13))
      (a!57 (and (not (= abi_word_1 #x8000000000000000))
                 (not (= abi_word_2 #x8000000000000000))
                 (= ((_ extract 63 62) abi_word_2) #b00)
                 (bvule ((_ extract 61 0) abi_word_2)
                        #b11111111100000000000000000000000000000000000000000000000000000)
                 (not (= abi_word_2 #x3fe0000000000000))
                 a!3
                 (not (= abi_word_1 #x3fe0000000000000))
                 a!5
                 a!6
                 (not a!11)
                 (not (or (not a!12) (= abi_word_0 #x0000000000000005)))
                 a!13))
      (a!58 (and (not (= abi_word_1 #x8000000000000000))
                 (not (= abi_word_2 #x8000000000000000))
                 (= ((_ extract 63 62) abi_word_2) #b00)
                 (bvule ((_ extract 61 0) abi_word_2)
                        #b11111111100000000000000000000000000000000000000000000000000000)
                 (not (= abi_word_2 #x3fe0000000000000))
                 a!3
                 (not (= abi_word_1 #x3fe0000000000000))
                 a!5
                 (or (not (bvule abi_word_2 abi_word_1))
                     (= abi_word_1 abi_word_2))
                 a!11
                 (not (or (not a!12) (= abi_word_0 #x0000000000000005)))
                 a!13))
      (a!59 (and (not (= abi_word_1 #x8000000000000000))
                 (not (= abi_word_2 #x8000000000000000))
                 (= ((_ extract 63 62) abi_word_2) #b00)
                 (bvule ((_ extract 61 0) abi_word_2)
                        #b11111111100000000000000000000000000000000000000000000000000000)
                 (not (= abi_word_2 #x3fe0000000000000))
                 a!3
                 (not (= abi_word_1 #x3fe0000000000000))
                 a!5
                 (or (not (bvule abi_word_2 abi_word_1))
                     (= abi_word_1 abi_word_2))
                 a!11
                 (or (not a!12) (= abi_word_0 #x0000000000000005))
                 a!13))
      (a!60 (and (not (= abi_word_1 #x8000000000000000))
                 (not (= abi_word_2 #x8000000000000000))
                 (= ((_ extract 63 62) abi_word_2) #b00)
                 (bvule ((_ extract 61 0) abi_word_2)
                        #b11111111100000000000000000000000000000000000000000000000000000)
                 (not (= abi_word_2 #x3fe0000000000000))
                 a!3
                 (not (= abi_word_1 #x3fe0000000000000))
                 a!5
                 (or (not (bvule abi_word_2 abi_word_1))
                     (= abi_word_1 abi_word_2))
                 (not a!11)
                 (not (or (not a!12) (= abi_word_0 #x0000000000000005)))
                 a!13))
      (a!61 (and (not (= abi_word_1 #x8000000000000000))
                 (not (= abi_word_2 #x8000000000000000))
                 (= ((_ extract 63 62) abi_word_2) #b00)
                 (bvule ((_ extract 61 0) abi_word_2)
                        #b11111111100000000000000000000000000000000000000000000000000000)
                 (not (= abi_word_2 #x3fe0000000000000))
                 a!3
                 (not (= abi_word_1 #x3fe0000000000000))
                 a!5
                 (or (not (bvule abi_word_2 abi_word_1))
                     (= abi_word_1 abi_word_2))
                 (not a!11)
                 (or (not a!12) (= abi_word_0 #x0000000000000005))
                 a!13))
      (a!62 (and (not (= abi_word_1 #x8000000000000000))
                 (= abi_word_2 #x8000000000000000)
                 a!4
                 (not a!5)
                 (not (= abi_word_1 #x0000000000000000))
                 a!11
                 (not (or (not a!12) (= abi_word_0 #x0000000000000005)))
                 a!13))
      (a!63 (and (not (= abi_word_1 #x8000000000000000))
                 (= abi_word_2 #x8000000000000000)
                 a!4
                 (not a!5)
                 (not (= abi_word_1 #x0000000000000000))
                 (not a!11)
                 (not (or (not a!12) (= abi_word_0 #x0000000000000005)))
                 a!13))
      (a!64 (and (not (= abi_word_1 #x8000000000000000))
                 (= abi_word_2 #x8000000000000000)
                 a!4
                 (not a!5)
                 (= abi_word_1 #x0000000000000000)
                 a!11
                 (not (or (not a!12) (= abi_word_0 #x0000000000000005)))
                 a!13))
      (a!65 (and (not (= abi_word_1 #x8000000000000000))
                 (= abi_word_2 #x8000000000000000)
                 a!4
                 (not a!5)
                 (= abi_word_1 #x0000000000000000)
                 (not a!11)
                 (not (or (not a!12) (= abi_word_0 #x0000000000000005)))
                 a!13))
      (a!66 (and (not (= abi_word_1 #x8000000000000000))
                 (= abi_word_2 #x8000000000000000)
                 a!4
                 a!5
                 (not (= abi_word_1 #x0000000000000000))
                 a!11
                 (not (or (not a!12) (= abi_word_0 #x0000000000000005)))
                 a!13))
      (a!67 (and (not (= abi_word_1 #x8000000000000000))
                 (= abi_word_2 #x8000000000000000)
                 a!4
                 a!5
                 (not (= abi_word_1 #x0000000000000000))
                 (not a!11)
                 (not (or (not a!12) (= abi_word_0 #x0000000000000005)))
                 a!13))
      (a!68 (and (not (= abi_word_1 #x8000000000000000))
                 (= abi_word_2 #x8000000000000000)
                 a!4
                 a!5
                 (= abi_word_1 #x0000000000000000)
                 a!11
                 (not (or (not a!12) (= abi_word_0 #x0000000000000005)))
                 a!13))
      (a!69 (and (not (= abi_word_1 #x8000000000000000))
                 (= abi_word_2 #x8000000000000000)
                 a!4
                 a!5
                 (= abi_word_1 #x0000000000000000)
                 (not a!11)
                 (not (or (not a!12) (= abi_word_0 #x0000000000000005)))
                 a!13))
      (a!70 (and (not (= abi_word_1 #x8000000000000000))
                 (= abi_word_2 #x8000000000000000)
                 a!3
                 (not (= abi_word_1 #x3fe0000000000000))
                 (not a!5)
                 (not (= abi_word_1 #x0000000000000000))
                 a!11
                 (not (or (not a!12) (= abi_word_0 #x0000000000000005)))
                 a!13))
      (a!71 (and (not (= abi_word_1 #x8000000000000000))
                 (= abi_word_2 #x8000000000000000)
                 a!3
                 (not (= abi_word_1 #x3fe0000000000000))
                 (not a!5)
                 (not (= abi_word_1 #x0000000000000000))
                 (not a!11)
                 (not (or (not a!12) (= abi_word_0 #x0000000000000005)))
                 a!13))
      (a!72 (and (not (= abi_word_1 #x8000000000000000))
                 (= abi_word_2 #x8000000000000000)
                 a!3
                 (not (= abi_word_1 #x3fe0000000000000))
                 (not a!5)
                 (= abi_word_1 #x0000000000000000)
                 a!11
                 (not (or (not a!12) (= abi_word_0 #x0000000000000005)))
                 a!13))
      (a!73 (and (not (= abi_word_1 #x8000000000000000))
                 (= abi_word_2 #x8000000000000000)
                 a!3
                 (not (= abi_word_1 #x3fe0000000000000))
                 (not a!5)
                 (= abi_word_1 #x0000000000000000)
                 (not a!11)
                 (not (or (not a!12) (= abi_word_0 #x0000000000000005)))
                 a!13))
      (a!74 (and (not (= abi_word_1 #x8000000000000000))
                 (= abi_word_2 #x8000000000000000)
                 a!3
                 (not (= abi_word_1 #x3fe0000000000000))
                 a!5
                 (not (= abi_word_1 #x0000000000000000))
                 a!11
                 (not (or (not a!12) (= abi_word_0 #x0000000000000005)))
                 a!13))
      (a!75 (and (not (= abi_word_1 #x8000000000000000))
                 (= abi_word_2 #x8000000000000000)
                 a!3
                 (not (= abi_word_1 #x3fe0000000000000))
                 a!5
                 (not (= abi_word_1 #x0000000000000000))
                 (not a!11)
                 (not (or (not a!12) (= abi_word_0 #x0000000000000005)))
                 a!13))
      (a!76 (and (not (= abi_word_1 #x8000000000000000))
                 (= abi_word_2 #x8000000000000000)
                 a!3
                 (not (= abi_word_1 #x3fe0000000000000))
                 a!5
                 (= abi_word_1 #x0000000000000000)
                 a!11
                 (not (or (not a!12) (= abi_word_0 #x0000000000000005)))
                 a!13))
      (a!77 (and (not (= abi_word_1 #x8000000000000000))
                 (= abi_word_2 #x8000000000000000)
                 a!3
                 (not (= abi_word_1 #x3fe0000000000000))
                 a!5
                 (= abi_word_1 #x0000000000000000)
                 (not a!11)
                 (not (or (not a!12) (= abi_word_0 #x0000000000000005)))
                 a!13))
      (a!78 (and (= abi_word_1 #x8000000000000000)
                 (not (= abi_word_2 #x8000000000000000))
                 a!2
                 (not a!5)
                 a!11
                 (not (or (not a!12) (= abi_word_0 #x0000000000000005)))
                 a!13))
      (a!79 (and (= abi_word_1 #x8000000000000000)
                 (not (= abi_word_2 #x8000000000000000))
                 a!2
                 (not a!5)
                 (not a!11)
                 (not (or (not a!12) (= abi_word_0 #x0000000000000005)))
                 a!13))
      (a!80 (and (= abi_word_1 #x8000000000000000)
                 (not (= abi_word_2 #x8000000000000000))
                 a!2
                 a!5
                 a!11
                 (not (or (not a!12) (= abi_word_0 #x0000000000000005)))
                 a!13))
      (a!81 (and (= abi_word_1 #x8000000000000000)
                 (not (= abi_word_2 #x8000000000000000))
                 a!2
                 a!5
                 (not a!11)
                 (not (or (not a!12) (= abi_word_0 #x0000000000000005)))
                 a!13))
      (a!82 (and (= abi_word_1 #x8000000000000000)
                 (not (= abi_word_2 #x8000000000000000))
                 (= ((_ extract 63 62) abi_word_2) #b00)
                 (bvule ((_ extract 61 0) abi_word_2)
                        #b11111111100000000000000000000000000000000000000000000000000000)
                 (not (= abi_word_2 #x3fe0000000000000))
                 (not a!5)
                 a!11
                 (not (or (not a!12) (= abi_word_0 #x0000000000000005)))
                 a!13))
      (a!83 (and (= abi_word_1 #x8000000000000000)
                 (not (= abi_word_2 #x8000000000000000))
                 (= ((_ extract 63 62) abi_word_2) #b00)
                 (bvule ((_ extract 61 0) abi_word_2)
                        #b11111111100000000000000000000000000000000000000000000000000000)
                 (not (= abi_word_2 #x3fe0000000000000))
                 (not a!5)
                 (not a!11)
                 (not (or (not a!12) (= abi_word_0 #x0000000000000005)))
                 a!13))
      (a!84 (and (= abi_word_1 #x8000000000000000)
                 (not (= abi_word_2 #x8000000000000000))
                 (= ((_ extract 63 62) abi_word_2) #b00)
                 (bvule ((_ extract 61 0) abi_word_2)
                        #b11111111100000000000000000000000000000000000000000000000000000)
                 (not (= abi_word_2 #x3fe0000000000000))
                 a!5
                 a!11
                 (not (or (not a!12) (= abi_word_0 #x0000000000000005)))
                 a!13))
      (a!85 (and (= abi_word_1 #x8000000000000000)
                 (not (= abi_word_2 #x8000000000000000))
                 (= ((_ extract 63 62) abi_word_2) #b00)
                 (bvule ((_ extract 61 0) abi_word_2)
                        #b11111111100000000000000000000000000000000000000000000000000000)
                 (not (= abi_word_2 #x3fe0000000000000))
                 a!5
                 (not a!11)
                 (not (or (not a!12) (= abi_word_0 #x0000000000000005)))
                 a!13))
      (a!86 (and (= abi_word_1 #x8000000000000000)
                 (= abi_word_2 #x8000000000000000)
                 (not a!5)
                 a!11
                 (not (or (not a!12) (= abi_word_0 #x0000000000000005)))
                 a!13))
      (a!87 (and (= abi_word_1 #x8000000000000000)
                 (= abi_word_2 #x8000000000000000)
                 (not a!5)
                 (not a!11)
                 (not (or (not a!12) (= abi_word_0 #x0000000000000005)))
                 a!13))
      (a!88 (and (= abi_word_1 #x8000000000000000)
                 (= abi_word_2 #x8000000000000000)
                 a!5
                 a!11
                 (not (or (not a!12) (= abi_word_0 #x0000000000000005)))
                 a!13))
      (a!89 (and (= abi_word_1 #x8000000000000000)
                 (= abi_word_2 #x8000000000000000)
                 a!5
                 (not a!11)
                 (not (or (not a!12) (= abi_word_0 #x0000000000000005)))
                 a!13)))
  (or a!1
      a!14
      (and (not (= abi_word_1 #x8000000000000000))
           (not (= abi_word_2 #x8000000000000000))
           a!2
           a!4
           (not a!5)
           a!6
           a!11
           (or (not a!12) (= abi_word_0 #x0000000000000005))
           a!13)
      a!15
      (and (not (= abi_word_1 #x8000000000000000))
           (not (= abi_word_2 #x8000000000000000))
           a!2
           a!4
           (not a!5)
           a!6
           (not a!11)
           (or (not a!12) (= abi_word_0 #x0000000000000005))
           a!13)
      a!16
      a!17
      a!18
      a!19
      a!20
      (and (not (= abi_word_1 #x8000000000000000))
           (not (= abi_word_2 #x8000000000000000))
           a!2
           a!4
           a!5
           a!6
           a!11
           (or (not a!12) (= abi_word_0 #x0000000000000005))
           a!13)
      a!21
      (and (not (= abi_word_1 #x8000000000000000))
           (not (= abi_word_2 #x8000000000000000))
           a!2
           a!4
           a!5
           a!6
           (not a!11)
           (or (not a!12) (= abi_word_0 #x0000000000000005))
           a!13)
      a!22
      a!23
      a!24
      a!25
      a!26
      (and (not (= abi_word_1 #x8000000000000000))
           (not (= abi_word_2 #x8000000000000000))
           a!2
           a!3
           (not (= abi_word_1 #x3fe0000000000000))
           (not a!5)
           a!6
           a!11
           (or (not a!12) (= abi_word_0 #x0000000000000005))
           a!13)
      a!27
      (and (not (= abi_word_1 #x8000000000000000))
           (not (= abi_word_2 #x8000000000000000))
           a!2
           a!3
           (not (= abi_word_1 #x3fe0000000000000))
           (not a!5)
           a!6
           (not a!11)
           (or (not a!12) (= abi_word_0 #x0000000000000005))
           a!13)
      a!28
      a!29
      a!30
      a!31
      a!32
      (and (not (= abi_word_1 #x8000000000000000))
           (not (= abi_word_2 #x8000000000000000))
           a!2
           a!3
           (not (= abi_word_1 #x3fe0000000000000))
           a!5
           a!6
           a!11
           (or (not a!12) (= abi_word_0 #x0000000000000005))
           a!13)
      a!33
      (and (not (= abi_word_1 #x8000000000000000))
           (not (= abi_word_2 #x8000000000000000))
           a!2
           a!3
           (not (= abi_word_1 #x3fe0000000000000))
           a!5
           a!6
           (not a!11)
           (or (not a!12) (= abi_word_0 #x0000000000000005))
           a!13)
      a!34
      a!35
      a!36
      a!37
      a!38
      (and (not (= abi_word_1 #x8000000000000000))
           (not (= abi_word_2 #x8000000000000000))
           (= ((_ extract 63 62) abi_word_2) #b00)
           (bvule ((_ extract 61 0) abi_word_2)
                  #b11111111100000000000000000000000000000000000000000000000000000)
           (not (= abi_word_2 #x3fe0000000000000))
           a!4
           (not a!5)
           a!6
           a!11
           (or (not a!12) (= abi_word_0 #x0000000000000005))
           a!13)
      a!39
      (and (not (= abi_word_1 #x8000000000000000))
           (not (= abi_word_2 #x8000000000000000))
           (= ((_ extract 63 62) abi_word_2) #b00)
           (bvule ((_ extract 61 0) abi_word_2)
                  #b11111111100000000000000000000000000000000000000000000000000000)
           (not (= abi_word_2 #x3fe0000000000000))
           a!4
           (not a!5)
           a!6
           (not a!11)
           (or (not a!12) (= abi_word_0 #x0000000000000005))
           a!13)
      a!40
      a!41
      a!42
      a!43
      a!44
      (and (not (= abi_word_1 #x8000000000000000))
           (not (= abi_word_2 #x8000000000000000))
           (= ((_ extract 63 62) abi_word_2) #b00)
           (bvule ((_ extract 61 0) abi_word_2)
                  #b11111111100000000000000000000000000000000000000000000000000000)
           (not (= abi_word_2 #x3fe0000000000000))
           a!4
           a!5
           a!6
           a!11
           (or (not a!12) (= abi_word_0 #x0000000000000005))
           a!13)
      a!45
      (and (not (= abi_word_1 #x8000000000000000))
           (not (= abi_word_2 #x8000000000000000))
           (= ((_ extract 63 62) abi_word_2) #b00)
           (bvule ((_ extract 61 0) abi_word_2)
                  #b11111111100000000000000000000000000000000000000000000000000000)
           (not (= abi_word_2 #x3fe0000000000000))
           a!4
           a!5
           a!6
           (not a!11)
           (or (not a!12) (= abi_word_0 #x0000000000000005))
           a!13)
      a!46
      a!47
      a!48
      a!49
      a!50
      (and (not (= abi_word_1 #x8000000000000000))
           (not (= abi_word_2 #x8000000000000000))
           (= ((_ extract 63 62) abi_word_2) #b00)
           (bvule ((_ extract 61 0) abi_word_2)
                  #b11111111100000000000000000000000000000000000000000000000000000)
           (not (= abi_word_2 #x3fe0000000000000))
           a!3
           (not (= abi_word_1 #x3fe0000000000000))
           (not a!5)
           a!6
           a!11
           (or (not a!12) (= abi_word_0 #x0000000000000005))
           a!13)
      a!51
      (and (not (= abi_word_1 #x8000000000000000))
           (not (= abi_word_2 #x8000000000000000))
           (= ((_ extract 63 62) abi_word_2) #b00)
           (bvule ((_ extract 61 0) abi_word_2)
                  #b11111111100000000000000000000000000000000000000000000000000000)
           (not (= abi_word_2 #x3fe0000000000000))
           a!3
           (not (= abi_word_1 #x3fe0000000000000))
           (not a!5)
           a!6
           (not a!11)
           (or (not a!12) (= abi_word_0 #x0000000000000005))
           a!13)
      a!52
      a!53
      a!54
      a!55
      a!56
      (and (not (= abi_word_1 #x8000000000000000))
           (not (= abi_word_2 #x8000000000000000))
           (= ((_ extract 63 62) abi_word_2) #b00)
           (bvule ((_ extract 61 0) abi_word_2)
                  #b11111111100000000000000000000000000000000000000000000000000000)
           (not (= abi_word_2 #x3fe0000000000000))
           a!3
           (not (= abi_word_1 #x3fe0000000000000))
           a!5
           a!6
           a!11
           (or (not a!12) (= abi_word_0 #x0000000000000005))
           a!13)
      a!57
      (and (not (= abi_word_1 #x8000000000000000))
           (not (= abi_word_2 #x8000000000000000))
           (= ((_ extract 63 62) abi_word_2) #b00)
           (bvule ((_ extract 61 0) abi_word_2)
                  #b11111111100000000000000000000000000000000000000000000000000000)
           (not (= abi_word_2 #x3fe0000000000000))
           a!3
           (not (= abi_word_1 #x3fe0000000000000))
           a!5
           a!6
           (not a!11)
           (or (not a!12) (= abi_word_0 #x0000000000000005))
           a!13)
      a!58
      a!59
      a!60
      a!61
      a!62
      (and (not (= abi_word_1 #x8000000000000000))
           (= abi_word_2 #x8000000000000000)
           a!4
           (not a!5)
           (not (= abi_word_1 #x0000000000000000))
           a!11
           (or (not a!12) (= abi_word_0 #x0000000000000005))
           a!13)
      a!63
      (and (not (= abi_word_1 #x8000000000000000))
           (= abi_word_2 #x8000000000000000)
           a!4
           (not a!5)
           (not (= abi_word_1 #x0000000000000000))
           (not a!11)
           (or (not a!12) (= abi_word_0 #x0000000000000005))
           a!13)
      a!64
      (and (not (= abi_word_1 #x8000000000000000))
           (= abi_word_2 #x8000000000000000)
           a!4
           (not a!5)
           (= abi_word_1 #x0000000000000000)
           a!11
           (or (not a!12) (= abi_word_0 #x0000000000000005))
           a!13)
      a!65
      (and (not (= abi_word_1 #x8000000000000000))
           (= abi_word_2 #x8000000000000000)
           a!4
           (not a!5)
           (= abi_word_1 #x0000000000000000)
           (not a!11)
           (or (not a!12) (= abi_word_0 #x0000000000000005))
           a!13)
      a!66
      (and (not (= abi_word_1 #x8000000000000000))
           (= abi_word_2 #x8000000000000000)
           a!4
           a!5
           (not (= abi_word_1 #x0000000000000000))
           a!11
           (or (not a!12) (= abi_word_0 #x0000000000000005))
           a!13)
      a!67
      (and (not (= abi_word_1 #x8000000000000000))
           (= abi_word_2 #x8000000000000000)
           a!4
           a!5
           (not (= abi_word_1 #x0000000000000000))
           (not a!11)
           (or (not a!12) (= abi_word_0 #x0000000000000005))
           a!13)
      a!68
      (and (not (= abi_word_1 #x8000000000000000))
           (= abi_word_2 #x8000000000000000)
           a!4
           a!5
           (= abi_word_1 #x0000000000000000)
           a!11
           (or (not a!12) (= abi_word_0 #x0000000000000005))
           a!13)
      a!69
      (and (not (= abi_word_1 #x8000000000000000))
           (= abi_word_2 #x8000000000000000)
           a!4
           a!5
           (= abi_word_1 #x0000000000000000)
           (not a!11)
           (or (not a!12) (= abi_word_0 #x0000000000000005))
           a!13)
      a!70
      (and (not (= abi_word_1 #x8000000000000000))
           (= abi_word_2 #x8000000000000000)
           a!3
           (not (= abi_word_1 #x3fe0000000000000))
           (not a!5)
           (not (= abi_word_1 #x0000000000000000))
           a!11
           (or (not a!12) (= abi_word_0 #x0000000000000005))
           a!13)
      a!71
      (and (not (= abi_word_1 #x8000000000000000))
           (= abi_word_2 #x8000000000000000)
           a!3
           (not (= abi_word_1 #x3fe0000000000000))
           (not a!5)
           (not (= abi_word_1 #x0000000000000000))
           (not a!11)
           (or (not a!12) (= abi_word_0 #x0000000000000005))
           a!13)
      a!72
      (and (not (= abi_word_1 #x8000000000000000))
           (= abi_word_2 #x8000000000000000)
           a!3
           (not (= abi_word_1 #x3fe0000000000000))
           (not a!5)
           (= abi_word_1 #x0000000000000000)
           a!11
           (or (not a!12) (= abi_word_0 #x0000000000000005))
           a!13)
      a!73
      (and (not (= abi_word_1 #x8000000000000000))
           (= abi_word_2 #x8000000000000000)
           a!3
           (not (= abi_word_1 #x3fe0000000000000))
           (not a!5)
           (= abi_word_1 #x0000000000000000)
           (not a!11)
           (or (not a!12) (= abi_word_0 #x0000000000000005))
           a!13)
      a!74
      (and (not (= abi_word_1 #x8000000000000000))
           (= abi_word_2 #x8000000000000000)
           a!3
           (not (= abi_word_1 #x3fe0000000000000))
           a!5
           (not (= abi_word_1 #x0000000000000000))
           a!11
           (or (not a!12) (= abi_word_0 #x0000000000000005))
           a!13)
      a!75
      (and (not (= abi_word_1 #x8000000000000000))
           (= abi_word_2 #x8000000000000000)
           a!3
           (not (= abi_word_1 #x3fe0000000000000))
           a!5
           (not (= abi_word_1 #x0000000000000000))
           (not a!11)
           (or (not a!12) (= abi_word_0 #x0000000000000005))
           a!13)
      a!76
      (and (not (= abi_word_1 #x8000000000000000))
           (= abi_word_2 #x8000000000000000)
           a!3
           (not (= abi_word_1 #x3fe0000000000000))
           a!5
           (= abi_word_1 #x0000000000000000)
           a!11
           (or (not a!12) (= abi_word_0 #x0000000000000005))
           a!13)
      a!77
      (and (not (= abi_word_1 #x8000000000000000))
           (= abi_word_2 #x8000000000000000)
           a!3
           (not (= abi_word_1 #x3fe0000000000000))
           a!5
           (= abi_word_1 #x0000000000000000)
           (not a!11)
           (or (not a!12) (= abi_word_0 #x0000000000000005))
           a!13)
      a!78
      (and (= abi_word_1 #x8000000000000000)
           (not (= abi_word_2 #x8000000000000000))
           a!2
           (not a!5)
           a!11
           (or (not a!12) (= abi_word_0 #x0000000000000005))
           a!13)
      a!79
      (and (= abi_word_1 #x8000000000000000)
           (not (= abi_word_2 #x8000000000000000))
           a!2
           (not a!5)
           (not a!11)
           (or (not a!12) (= abi_word_0 #x0000000000000005))
           a!13)
      a!80
      (and (= abi_word_1 #x8000000000000000)
           (not (= abi_word_2 #x8000000000000000))
           a!2
           a!5
           a!11
           (or (not a!12) (= abi_word_0 #x0000000000000005))
           a!13)
      a!81
      (and (= abi_word_1 #x8000000000000000)
           (not (= abi_word_2 #x8000000000000000))
           a!2
           a!5
           (not a!11)
           (or (not a!12) (= abi_word_0 #x0000000000000005))
           a!13)
      a!82
      (and (= abi_word_1 #x8000000000000000)
           (not (= abi_word_2 #x8000000000000000))
           (= ((_ extract 63 62) abi_word_2) #b00)
           (bvule ((_ extract 61 0) abi_word_2)
                  #b11111111100000000000000000000000000000000000000000000000000000)
           (not (= abi_word_2 #x3fe0000000000000))
           (not a!5)
           a!11
           (or (not a!12) (= abi_word_0 #x0000000000000005))
           a!13)
      a!83
      (and (= abi_word_1 #x8000000000000000)
           (not (= abi_word_2 #x8000000000000000))
           (= ((_ extract 63 62) abi_word_2) #b00)
           (bvule ((_ extract 61 0) abi_word_2)
                  #b11111111100000000000000000000000000000000000000000000000000000)
           (not (= abi_word_2 #x3fe0000000000000))
           (not a!5)
           (not a!11)
           (or (not a!12) (= abi_word_0 #x0000000000000005))
           a!13)
      a!84
      (and (= abi_word_1 #x8000000000000000)
           (not (= abi_word_2 #x8000000000000000))
           (= ((_ extract 63 62) abi_word_2) #b00)
           (bvule ((_ extract 61 0) abi_word_2)
                  #b11111111100000000000000000000000000000000000000000000000000000)
           (not (= abi_word_2 #x3fe0000000000000))
           a!5
           a!11
           (or (not a!12) (= abi_word_0 #x0000000000000005))
           a!13)
      a!85
      (and (= abi_word_1 #x8000000000000000)
           (not (= abi_word_2 #x8000000000000000))
           (= ((_ extract 63 62) abi_word_2) #b00)
           (bvule ((_ extract 61 0) abi_word_2)
                  #b11111111100000000000000000000000000000000000000000000000000000)
           (not (= abi_word_2 #x3fe0000000000000))
           a!5
           (not a!11)
           (or (not a!12) (= abi_word_0 #x0000000000000005))
           a!13)
      a!86
      (and (= abi_word_1 #x8000000000000000)
           (= abi_word_2 #x8000000000000000)
           (not a!5)
           a!11
           (or (not a!12) (= abi_word_0 #x0000000000000005))
           a!13)
      a!87
      (and (= abi_word_1 #x8000000000000000)
           (= abi_word_2 #x8000000000000000)
           (not a!5)
           (not a!11)
           (or (not a!12) (= abi_word_0 #x0000000000000005))
           a!13)
      a!88
      (and (= abi_word_1 #x8000000000000000)
           (= abi_word_2 #x8000000000000000)
           a!5
           a!11
           (or (not a!12) (= abi_word_0 #x0000000000000005))
           a!13)
      a!89
      (and (= abi_word_1 #x8000000000000000)
           (= abi_word_2 #x8000000000000000)
           a!5
           (not a!11)
           (or (not a!12) (= abi_word_0 #x0000000000000005))
           a!13)
      false))))))

(check-sat)
