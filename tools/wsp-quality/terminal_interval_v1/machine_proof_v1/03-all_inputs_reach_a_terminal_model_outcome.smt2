(declare-fun initial_rsp () (_ BitVec 64))
(declare-fun abi_word_0 () (_ BitVec 64))
(declare-fun abi_word_2 () (_ BitVec 64))
(declare-fun abi_word_1 () (_ BitVec 64))
(assert (bvuge initial_rsp #x0000000000004000))
(assert (bvule initial_rsp #xfffffffffffffff0))
(assert (= (bvand initial_rsp #x000000000000000f) #x0000000000000008))
(assert (let ((a!1 (not (and (= ((_ extract 63 62) abi_word_2) #b00)
                     (bvule ((_ extract 61 0) abi_word_2)
                            #b11111111100000000000000000000000000000000000000000000000000000)
                     (not (= abi_word_2 #x3fe0000000000000)))))
      (a!2 (or (not (= ((_ extract 63 62) abi_word_1) #b00))
               (bvule #b11111111100000000000000000000000000000000000000000000000000000
                      ((_ extract 61 0) abi_word_1))))
      (a!4 (or (not (= ((_ extract 63 3) abi_word_0)
                       #b0000000000000000000000000000000000000000000000000000000000000))
               (bvule #b100 ((_ extract 2 0) abi_word_0))))
      (a!5 (not (or (not (bvule abi_word_2 abi_word_1))
                    (= abi_word_1 abi_word_2))))
      (a!6 (or (not (= ((_ extract 63 62) abi_word_1) #b00))
               (bvule #b11111111110000000000000000000000000000000000000000000000000000
                      ((_ extract 61 0) abi_word_1))))
      (a!8 (or (not (= ((_ extract 63 62) abi_word_2) #b00))
               (bvule #b11111111110000000000000000000000000000000000000000000000000000
                      ((_ extract 61 0) abi_word_2))))
      (a!11 (or (not (= ((_ extract 63 3) abi_word_0)
                        #b0000000000000000000000000000000000000000000000000000000000000))
                (bvule #b101 ((_ extract 2 0) abi_word_0)))))
(let ((a!3 (not (and a!2 (not (= abi_word_1 #x3fe0000000000000)))))
      (a!7 (bvor (ite (or (not a!6) (= abi_word_1 #x3ff0000000000000))
                      #x0000000000000001
                      #x0000000000000000)
                 (ite (= abi_word_1 #x8000000000000000)
                      #x0000000000000001
                      #x0000000000000000)))
      (a!9 (bvor (ite (or (not a!8) (= abi_word_2 #x3ff0000000000000))
                      #x0000000000000001
                      #x0000000000000000)
                 (ite (= abi_word_2 #x8000000000000000)
                      #x0000000000000001
                      #x0000000000000000))))
(let ((a!10 (= (bvnot (bvor (bvnot a!7) (bvnot a!9))) #x0000000000000000)))
(let ((a!12 (and (not (= abi_word_1 #x8000000000000000))
                 (not (= abi_word_2 #x8000000000000000))
                 a!1
                 a!3
                 (not a!4)
                 a!5
                 a!10
                 (not (or (not a!11) (= abi_word_0 #x0000000000000005)))))
      (a!13 (and (not (= abi_word_1 #x8000000000000000))
                 (not (= abi_word_2 #x8000000000000000))
                 a!1
                 a!3
                 (not a!4)
                 a!5
                 (not a!10)
                 (not (or (not a!11) (= abi_word_0 #x0000000000000005)))))
      (a!14 (and (not (= abi_word_1 #x8000000000000000))
                 (not (= abi_word_2 #x8000000000000000))
                 a!1
                 a!3
                 (not a!4)
                 (or (not (bvule abi_word_2 abi_word_1))
                     (= abi_word_1 abi_word_2))
                 a!10
                 (not (or (not a!11) (= abi_word_0 #x0000000000000005)))))
      (a!15 (and (not (= abi_word_1 #x8000000000000000))
                 (not (= abi_word_2 #x8000000000000000))
                 a!1
                 a!3
                 (not a!4)
                 (or (not (bvule abi_word_2 abi_word_1))
                     (= abi_word_1 abi_word_2))
                 a!10
                 (or (not a!11) (= abi_word_0 #x0000000000000005))))
      (a!16 (and (not (= abi_word_1 #x8000000000000000))
                 (not (= abi_word_2 #x8000000000000000))
                 a!1
                 a!3
                 (not a!4)
                 (or (not (bvule abi_word_2 abi_word_1))
                     (= abi_word_1 abi_word_2))
                 (not a!10)
                 (not (or (not a!11) (= abi_word_0 #x0000000000000005)))))
      (a!17 (and (not (= abi_word_1 #x8000000000000000))
                 (not (= abi_word_2 #x8000000000000000))
                 a!1
                 a!3
                 (not a!4)
                 (or (not (bvule abi_word_2 abi_word_1))
                     (= abi_word_1 abi_word_2))
                 (not a!10)
                 (or (not a!11) (= abi_word_0 #x0000000000000005))))
      (a!18 (and (not (= abi_word_1 #x8000000000000000))
                 (not (= abi_word_2 #x8000000000000000))
                 a!1
                 a!3
                 a!4
                 a!5
                 a!10
                 (not (or (not a!11) (= abi_word_0 #x0000000000000005)))))
      (a!19 (and (not (= abi_word_1 #x8000000000000000))
                 (not (= abi_word_2 #x8000000000000000))
                 a!1
                 a!3
                 a!4
                 a!5
                 (not a!10)
                 (not (or (not a!11) (= abi_word_0 #x0000000000000005)))))
      (a!20 (and (not (= abi_word_1 #x8000000000000000))
                 (not (= abi_word_2 #x8000000000000000))
                 a!1
                 a!3
                 a!4
                 (or (not (bvule abi_word_2 abi_word_1))
                     (= abi_word_1 abi_word_2))
                 a!10
                 (not (or (not a!11) (= abi_word_0 #x0000000000000005)))))
      (a!21 (and (not (= abi_word_1 #x8000000000000000))
                 (not (= abi_word_2 #x8000000000000000))
                 a!1
                 a!3
                 a!4
                 (or (not (bvule abi_word_2 abi_word_1))
                     (= abi_word_1 abi_word_2))
                 a!10
                 (or (not a!11) (= abi_word_0 #x0000000000000005))))
      (a!22 (and (not (= abi_word_1 #x8000000000000000))
                 (not (= abi_word_2 #x8000000000000000))
                 a!1
                 a!3
                 a!4
                 (or (not (bvule abi_word_2 abi_word_1))
                     (= abi_word_1 abi_word_2))
                 (not a!10)
                 (not (or (not a!11) (= abi_word_0 #x0000000000000005)))))
      (a!23 (and (not (= abi_word_1 #x8000000000000000))
                 (not (= abi_word_2 #x8000000000000000))
                 a!1
                 a!3
                 a!4
                 (or (not (bvule abi_word_2 abi_word_1))
                     (= abi_word_1 abi_word_2))
                 (not a!10)
                 (or (not a!11) (= abi_word_0 #x0000000000000005))))
      (a!24 (and (not (= abi_word_1 #x8000000000000000))
                 (not (= abi_word_2 #x8000000000000000))
                 a!1
                 a!2
                 (not (= abi_word_1 #x3fe0000000000000))
                 (not a!4)
                 a!5
                 a!10
                 (not (or (not a!11) (= abi_word_0 #x0000000000000005)))))
      (a!25 (and (not (= abi_word_1 #x8000000000000000))
                 (not (= abi_word_2 #x8000000000000000))
                 a!1
                 a!2
                 (not (= abi_word_1 #x3fe0000000000000))
                 (not a!4)
                 a!5
                 (not a!10)
                 (not (or (not a!11) (= abi_word_0 #x0000000000000005)))))
      (a!26 (and (not (= abi_word_1 #x8000000000000000))
                 (not (= abi_word_2 #x8000000000000000))
                 a!1
                 a!2
                 (not (= abi_word_1 #x3fe0000000000000))
                 (not a!4)
                 (or (not (bvule abi_word_2 abi_word_1))
                     (= abi_word_1 abi_word_2))
                 a!10
                 (not (or (not a!11) (= abi_word_0 #x0000000000000005)))))
      (a!27 (and (not (= abi_word_1 #x8000000000000000))
                 (not (= abi_word_2 #x8000000000000000))
                 a!1
                 a!2
                 (not (= abi_word_1 #x3fe0000000000000))
                 (not a!4)
                 (or (not (bvule abi_word_2 abi_word_1))
                     (= abi_word_1 abi_word_2))
                 a!10
                 (or (not a!11) (= abi_word_0 #x0000000000000005))))
      (a!28 (and (not (= abi_word_1 #x8000000000000000))
                 (not (= abi_word_2 #x8000000000000000))
                 a!1
                 a!2
                 (not (= abi_word_1 #x3fe0000000000000))
                 (not a!4)
                 (or (not (bvule abi_word_2 abi_word_1))
                     (= abi_word_1 abi_word_2))
                 (not a!10)
                 (not (or (not a!11) (= abi_word_0 #x0000000000000005)))))
      (a!29 (and (not (= abi_word_1 #x8000000000000000))
                 (not (= abi_word_2 #x8000000000000000))
                 a!1
                 a!2
                 (not (= abi_word_1 #x3fe0000000000000))
                 (not a!4)
                 (or (not (bvule abi_word_2 abi_word_1))
                     (= abi_word_1 abi_word_2))
                 (not a!10)
                 (or (not a!11) (= abi_word_0 #x0000000000000005))))
      (a!30 (and (not (= abi_word_1 #x8000000000000000))
                 (not (= abi_word_2 #x8000000000000000))
                 a!1
                 a!2
                 (not (= abi_word_1 #x3fe0000000000000))
                 a!4
                 a!5
                 a!10
                 (not (or (not a!11) (= abi_word_0 #x0000000000000005)))))
      (a!31 (and (not (= abi_word_1 #x8000000000000000))
                 (not (= abi_word_2 #x8000000000000000))
                 a!1
                 a!2
                 (not (= abi_word_1 #x3fe0000000000000))
                 a!4
                 a!5
                 (not a!10)
                 (not (or (not a!11) (= abi_word_0 #x0000000000000005)))))
      (a!32 (and (not (= abi_word_1 #x8000000000000000))
                 (not (= abi_word_2 #x8000000000000000))
                 a!1
                 a!2
                 (not (= abi_word_1 #x3fe0000000000000))
                 a!4
                 (or (not (bvule abi_word_2 abi_word_1))
                     (= abi_word_1 abi_word_2))
                 a!10
                 (not (or (not a!11) (= abi_word_0 #x0000000000000005)))))
      (a!33 (and (not (= abi_word_1 #x8000000000000000))
                 (not (= abi_word_2 #x8000000000000000))
                 a!1
                 a!2
                 (not (= abi_word_1 #x3fe0000000000000))
                 a!4
                 (or (not (bvule abi_word_2 abi_word_1))
                     (= abi_word_1 abi_word_2))
                 a!10
                 (or (not a!11) (= abi_word_0 #x0000000000000005))))
      (a!34 (and (not (= abi_word_1 #x8000000000000000))
                 (not (= abi_word_2 #x8000000000000000))
                 a!1
                 a!2
                 (not (= abi_word_1 #x3fe0000000000000))
                 a!4
                 (or (not (bvule abi_word_2 abi_word_1))
                     (= abi_word_1 abi_word_2))
                 (not a!10)
                 (not (or (not a!11) (= abi_word_0 #x0000000000000005)))))
      (a!35 (and (not (= abi_word_1 #x8000000000000000))
                 (not (= abi_word_2 #x8000000000000000))
                 a!1
                 a!2
                 (not (= abi_word_1 #x3fe0000000000000))
                 a!4
                 (or (not (bvule abi_word_2 abi_word_1))
                     (= abi_word_1 abi_word_2))
                 (not a!10)
                 (or (not a!11) (= abi_word_0 #x0000000000000005))))
      (a!36 (and (not (= abi_word_1 #x8000000000000000))
                 (not (= abi_word_2 #x8000000000000000))
                 (= ((_ extract 63 62) abi_word_2) #b00)
                 (bvule ((_ extract 61 0) abi_word_2)
                        #b11111111100000000000000000000000000000000000000000000000000000)
                 (not (= abi_word_2 #x3fe0000000000000))
                 a!3
                 (not a!4)
                 a!5
                 a!10
                 (not (or (not a!11) (= abi_word_0 #x0000000000000005)))))
      (a!37 (and (not (= abi_word_1 #x8000000000000000))
                 (not (= abi_word_2 #x8000000000000000))
                 (= ((_ extract 63 62) abi_word_2) #b00)
                 (bvule ((_ extract 61 0) abi_word_2)
                        #b11111111100000000000000000000000000000000000000000000000000000)
                 (not (= abi_word_2 #x3fe0000000000000))
                 a!3
                 (not a!4)
                 a!5
                 (not a!10)
                 (not (or (not a!11) (= abi_word_0 #x0000000000000005)))))
      (a!38 (and (not (= abi_word_1 #x8000000000000000))
                 (not (= abi_word_2 #x8000000000000000))
                 (= ((_ extract 63 62) abi_word_2) #b00)
                 (bvule ((_ extract 61 0) abi_word_2)
                        #b11111111100000000000000000000000000000000000000000000000000000)
                 (not (= abi_word_2 #x3fe0000000000000))
                 a!3
                 (not a!4)
                 (or (not (bvule abi_word_2 abi_word_1))
                     (= abi_word_1 abi_word_2))
                 a!10
                 (not (or (not a!11) (= abi_word_0 #x0000000000000005)))))
      (a!39 (and (not (= abi_word_1 #x8000000000000000))
                 (not (= abi_word_2 #x8000000000000000))
                 (= ((_ extract 63 62) abi_word_2) #b00)
                 (bvule ((_ extract 61 0) abi_word_2)
                        #b11111111100000000000000000000000000000000000000000000000000000)
                 (not (= abi_word_2 #x3fe0000000000000))
                 a!3
                 (not a!4)
                 (or (not (bvule abi_word_2 abi_word_1))
                     (= abi_word_1 abi_word_2))
                 a!10
                 (or (not a!11) (= abi_word_0 #x0000000000000005))))
      (a!40 (and (not (= abi_word_1 #x8000000000000000))
                 (not (= abi_word_2 #x8000000000000000))
                 (= ((_ extract 63 62) abi_word_2) #b00)
                 (bvule ((_ extract 61 0) abi_word_2)
                        #b11111111100000000000000000000000000000000000000000000000000000)
                 (not (= abi_word_2 #x3fe0000000000000))
                 a!3
                 (not a!4)
                 (or (not (bvule abi_word_2 abi_word_1))
                     (= abi_word_1 abi_word_2))
                 (not a!10)
                 (not (or (not a!11) (= abi_word_0 #x0000000000000005)))))
      (a!41 (and (not (= abi_word_1 #x8000000000000000))
                 (not (= abi_word_2 #x8000000000000000))
                 (= ((_ extract 63 62) abi_word_2) #b00)
                 (bvule ((_ extract 61 0) abi_word_2)
                        #b11111111100000000000000000000000000000000000000000000000000000)
                 (not (= abi_word_2 #x3fe0000000000000))
                 a!3
                 (not a!4)
                 (or (not (bvule abi_word_2 abi_word_1))
                     (= abi_word_1 abi_word_2))
                 (not a!10)
                 (or (not a!11) (= abi_word_0 #x0000000000000005))))
      (a!42 (and (not (= abi_word_1 #x8000000000000000))
                 (not (= abi_word_2 #x8000000000000000))
                 (= ((_ extract 63 62) abi_word_2) #b00)
                 (bvule ((_ extract 61 0) abi_word_2)
                        #b11111111100000000000000000000000000000000000000000000000000000)
                 (not (= abi_word_2 #x3fe0000000000000))
                 a!3
                 a!4
                 a!5
                 a!10
                 (not (or (not a!11) (= abi_word_0 #x0000000000000005)))))
      (a!43 (and (not (= abi_word_1 #x8000000000000000))
                 (not (= abi_word_2 #x8000000000000000))
                 (= ((_ extract 63 62) abi_word_2) #b00)
                 (bvule ((_ extract 61 0) abi_word_2)
                        #b11111111100000000000000000000000000000000000000000000000000000)
                 (not (= abi_word_2 #x3fe0000000000000))
                 a!3
                 a!4
                 a!5
                 (not a!10)
                 (not (or (not a!11) (= abi_word_0 #x0000000000000005)))))
      (a!44 (and (not (= abi_word_1 #x8000000000000000))
                 (not (= abi_word_2 #x8000000000000000))
                 (= ((_ extract 63 62) abi_word_2) #b00)
                 (bvule ((_ extract 61 0) abi_word_2)
                        #b11111111100000000000000000000000000000000000000000000000000000)
                 (not (= abi_word_2 #x3fe0000000000000))
                 a!3
                 a!4
                 (or (not (bvule abi_word_2 abi_word_1))
                     (= abi_word_1 abi_word_2))
                 a!10
                 (not (or (not a!11) (= abi_word_0 #x0000000000000005)))))
      (a!45 (and (not (= abi_word_1 #x8000000000000000))
                 (not (= abi_word_2 #x8000000000000000))
                 (= ((_ extract 63 62) abi_word_2) #b00)
                 (bvule ((_ extract 61 0) abi_word_2)
                        #b11111111100000000000000000000000000000000000000000000000000000)
                 (not (= abi_word_2 #x3fe0000000000000))
                 a!3
                 a!4
                 (or (not (bvule abi_word_2 abi_word_1))
                     (= abi_word_1 abi_word_2))
                 a!10
                 (or (not a!11) (= abi_word_0 #x0000000000000005))))
      (a!46 (and (not (= abi_word_1 #x8000000000000000))
                 (not (= abi_word_2 #x8000000000000000))
                 (= ((_ extract 63 62) abi_word_2) #b00)
                 (bvule ((_ extract 61 0) abi_word_2)
                        #b11111111100000000000000000000000000000000000000000000000000000)
                 (not (= abi_word_2 #x3fe0000000000000))
                 a!3
                 a!4
                 (or (not (bvule abi_word_2 abi_word_1))
                     (= abi_word_1 abi_word_2))
                 (not a!10)
                 (not (or (not a!11) (= abi_word_0 #x0000000000000005)))))
      (a!47 (and (not (= abi_word_1 #x8000000000000000))
                 (not (= abi_word_2 #x8000000000000000))
                 (= ((_ extract 63 62) abi_word_2) #b00)
                 (bvule ((_ extract 61 0) abi_word_2)
                        #b11111111100000000000000000000000000000000000000000000000000000)
                 (not (= abi_word_2 #x3fe0000000000000))
                 a!3
                 a!4
                 (or (not (bvule abi_word_2 abi_word_1))
                     (= abi_word_1 abi_word_2))
                 (not a!10)
                 (or (not a!11) (= abi_word_0 #x0000000000000005))))
      (a!48 (and (not (= abi_word_1 #x8000000000000000))
                 (not (= abi_word_2 #x8000000000000000))
                 (= ((_ extract 63 62) abi_word_2) #b00)
                 (bvule ((_ extract 61 0) abi_word_2)
                        #b11111111100000000000000000000000000000000000000000000000000000)
                 (not (= abi_word_2 #x3fe0000000000000))
                 a!2
                 (not (= abi_word_1 #x3fe0000000000000))
                 (not a!4)
                 a!5
                 a!10
                 (not (or (not a!11) (= abi_word_0 #x0000000000000005)))))
      (a!49 (and (not (= abi_word_1 #x8000000000000000))
                 (not (= abi_word_2 #x8000000000000000))
                 (= ((_ extract 63 62) abi_word_2) #b00)
                 (bvule ((_ extract 61 0) abi_word_2)
                        #b11111111100000000000000000000000000000000000000000000000000000)
                 (not (= abi_word_2 #x3fe0000000000000))
                 a!2
                 (not (= abi_word_1 #x3fe0000000000000))
                 (not a!4)
                 a!5
                 (not a!10)
                 (not (or (not a!11) (= abi_word_0 #x0000000000000005)))))
      (a!50 (and (not (= abi_word_1 #x8000000000000000))
                 (not (= abi_word_2 #x8000000000000000))
                 (= ((_ extract 63 62) abi_word_2) #b00)
                 (bvule ((_ extract 61 0) abi_word_2)
                        #b11111111100000000000000000000000000000000000000000000000000000)
                 (not (= abi_word_2 #x3fe0000000000000))
                 a!2
                 (not (= abi_word_1 #x3fe0000000000000))
                 (not a!4)
                 (or (not (bvule abi_word_2 abi_word_1))
                     (= abi_word_1 abi_word_2))
                 a!10
                 (not (or (not a!11) (= abi_word_0 #x0000000000000005)))))
      (a!51 (and (not (= abi_word_1 #x8000000000000000))
                 (not (= abi_word_2 #x8000000000000000))
                 (= ((_ extract 63 62) abi_word_2) #b00)
                 (bvule ((_ extract 61 0) abi_word_2)
                        #b11111111100000000000000000000000000000000000000000000000000000)
                 (not (= abi_word_2 #x3fe0000000000000))
                 a!2
                 (not (= abi_word_1 #x3fe0000000000000))
                 (not a!4)
                 (or (not (bvule abi_word_2 abi_word_1))
                     (= abi_word_1 abi_word_2))
                 a!10
                 (or (not a!11) (= abi_word_0 #x0000000000000005))))
      (a!52 (and (not (= abi_word_1 #x8000000000000000))
                 (not (= abi_word_2 #x8000000000000000))
                 (= ((_ extract 63 62) abi_word_2) #b00)
                 (bvule ((_ extract 61 0) abi_word_2)
                        #b11111111100000000000000000000000000000000000000000000000000000)
                 (not (= abi_word_2 #x3fe0000000000000))
                 a!2
                 (not (= abi_word_1 #x3fe0000000000000))
                 (not a!4)
                 (or (not (bvule abi_word_2 abi_word_1))
                     (= abi_word_1 abi_word_2))
                 (not a!10)
                 (not (or (not a!11) (= abi_word_0 #x0000000000000005)))))
      (a!53 (and (not (= abi_word_1 #x8000000000000000))
                 (not (= abi_word_2 #x8000000000000000))
                 (= ((_ extract 63 62) abi_word_2) #b00)
                 (bvule ((_ extract 61 0) abi_word_2)
                        #b11111111100000000000000000000000000000000000000000000000000000)
                 (not (= abi_word_2 #x3fe0000000000000))
                 a!2
                 (not (= abi_word_1 #x3fe0000000000000))
                 (not a!4)
                 (or (not (bvule abi_word_2 abi_word_1))
                     (= abi_word_1 abi_word_2))
                 (not a!10)
                 (or (not a!11) (= abi_word_0 #x0000000000000005))))
      (a!54 (and (not (= abi_word_1 #x8000000000000000))
                 (not (= abi_word_2 #x8000000000000000))
                 (= ((_ extract 63 62) abi_word_2) #b00)
                 (bvule ((_ extract 61 0) abi_word_2)
                        #b11111111100000000000000000000000000000000000000000000000000000)
                 (not (= abi_word_2 #x3fe0000000000000))
                 a!2
                 (not (= abi_word_1 #x3fe0000000000000))
                 a!4
                 a!5
                 a!10
                 (not (or (not a!11) (= abi_word_0 #x0000000000000005)))))
      (a!55 (and (not (= abi_word_1 #x8000000000000000))
                 (not (= abi_word_2 #x8000000000000000))
                 (= ((_ extract 63 62) abi_word_2) #b00)
                 (bvule ((_ extract 61 0) abi_word_2)
                        #b11111111100000000000000000000000000000000000000000000000000000)
                 (not (= abi_word_2 #x3fe0000000000000))
                 a!2
                 (not (= abi_word_1 #x3fe0000000000000))
                 a!4
                 a!5
                 (not a!10)
                 (not (or (not a!11) (= abi_word_0 #x0000000000000005)))))
      (a!56 (and (not (= abi_word_1 #x8000000000000000))
                 (not (= abi_word_2 #x8000000000000000))
                 (= ((_ extract 63 62) abi_word_2) #b00)
                 (bvule ((_ extract 61 0) abi_word_2)
                        #b11111111100000000000000000000000000000000000000000000000000000)
                 (not (= abi_word_2 #x3fe0000000000000))
                 a!2
                 (not (= abi_word_1 #x3fe0000000000000))
                 a!4
                 (or (not (bvule abi_word_2 abi_word_1))
                     (= abi_word_1 abi_word_2))
                 a!10
                 (not (or (not a!11) (= abi_word_0 #x0000000000000005)))))
      (a!57 (and (not (= abi_word_1 #x8000000000000000))
                 (not (= abi_word_2 #x8000000000000000))
                 (= ((_ extract 63 62) abi_word_2) #b00)
                 (bvule ((_ extract 61 0) abi_word_2)
                        #b11111111100000000000000000000000000000000000000000000000000000)
                 (not (= abi_word_2 #x3fe0000000000000))
                 a!2
                 (not (= abi_word_1 #x3fe0000000000000))
                 a!4
                 (or (not (bvule abi_word_2 abi_word_1))
                     (= abi_word_1 abi_word_2))
                 a!10
                 (or (not a!11) (= abi_word_0 #x0000000000000005))))
      (a!58 (and (not (= abi_word_1 #x8000000000000000))
                 (not (= abi_word_2 #x8000000000000000))
                 (= ((_ extract 63 62) abi_word_2) #b00)
                 (bvule ((_ extract 61 0) abi_word_2)
                        #b11111111100000000000000000000000000000000000000000000000000000)
                 (not (= abi_word_2 #x3fe0000000000000))
                 a!2
                 (not (= abi_word_1 #x3fe0000000000000))
                 a!4
                 (or (not (bvule abi_word_2 abi_word_1))
                     (= abi_word_1 abi_word_2))
                 (not a!10)
                 (not (or (not a!11) (= abi_word_0 #x0000000000000005)))))
      (a!59 (and (not (= abi_word_1 #x8000000000000000))
                 (not (= abi_word_2 #x8000000000000000))
                 (= ((_ extract 63 62) abi_word_2) #b00)
                 (bvule ((_ extract 61 0) abi_word_2)
                        #b11111111100000000000000000000000000000000000000000000000000000)
                 (not (= abi_word_2 #x3fe0000000000000))
                 a!2
                 (not (= abi_word_1 #x3fe0000000000000))
                 a!4
                 (or (not (bvule abi_word_2 abi_word_1))
                     (= abi_word_1 abi_word_2))
                 (not a!10)
                 (or (not a!11) (= abi_word_0 #x0000000000000005))))
      (a!60 (and (not (= abi_word_1 #x8000000000000000))
                 (= abi_word_2 #x8000000000000000)
                 a!3
                 (not a!4)
                 (not (= abi_word_1 #x0000000000000000))
                 a!10
                 (not (or (not a!11) (= abi_word_0 #x0000000000000005)))))
      (a!61 (and (not (= abi_word_1 #x8000000000000000))
                 (= abi_word_2 #x8000000000000000)
                 a!3
                 (not a!4)
                 (not (= abi_word_1 #x0000000000000000))
                 (not a!10)
                 (not (or (not a!11) (= abi_word_0 #x0000000000000005)))))
      (a!62 (and (not (= abi_word_1 #x8000000000000000))
                 (= abi_word_2 #x8000000000000000)
                 a!3
                 (not a!4)
                 (= abi_word_1 #x0000000000000000)
                 a!10
                 (not (or (not a!11) (= abi_word_0 #x0000000000000005)))))
      (a!63 (and (not (= abi_word_1 #x8000000000000000))
                 (= abi_word_2 #x8000000000000000)
                 a!3
                 (not a!4)
                 (= abi_word_1 #x0000000000000000)
                 (not a!10)
                 (not (or (not a!11) (= abi_word_0 #x0000000000000005)))))
      (a!64 (and (not (= abi_word_1 #x8000000000000000))
                 (= abi_word_2 #x8000000000000000)
                 a!3
                 a!4
                 (not (= abi_word_1 #x0000000000000000))
                 a!10
                 (not (or (not a!11) (= abi_word_0 #x0000000000000005)))))
      (a!65 (and (not (= abi_word_1 #x8000000000000000))
                 (= abi_word_2 #x8000000000000000)
                 a!3
                 a!4
                 (not (= abi_word_1 #x0000000000000000))
                 (not a!10)
                 (not (or (not a!11) (= abi_word_0 #x0000000000000005)))))
      (a!66 (and (not (= abi_word_1 #x8000000000000000))
                 (= abi_word_2 #x8000000000000000)
                 a!3
                 a!4
                 (= abi_word_1 #x0000000000000000)
                 a!10
                 (not (or (not a!11) (= abi_word_0 #x0000000000000005)))))
      (a!67 (and (not (= abi_word_1 #x8000000000000000))
                 (= abi_word_2 #x8000000000000000)
                 a!3
                 a!4
                 (= abi_word_1 #x0000000000000000)
                 (not a!10)
                 (not (or (not a!11) (= abi_word_0 #x0000000000000005)))))
      (a!68 (and (not (= abi_word_1 #x8000000000000000))
                 (= abi_word_2 #x8000000000000000)
                 a!2
                 (not (= abi_word_1 #x3fe0000000000000))
                 (not a!4)
                 (not (= abi_word_1 #x0000000000000000))
                 a!10
                 (not (or (not a!11) (= abi_word_0 #x0000000000000005)))))
      (a!69 (and (not (= abi_word_1 #x8000000000000000))
                 (= abi_word_2 #x8000000000000000)
                 a!2
                 (not (= abi_word_1 #x3fe0000000000000))
                 (not a!4)
                 (not (= abi_word_1 #x0000000000000000))
                 (not a!10)
                 (not (or (not a!11) (= abi_word_0 #x0000000000000005)))))
      (a!70 (and (not (= abi_word_1 #x8000000000000000))
                 (= abi_word_2 #x8000000000000000)
                 a!2
                 (not (= abi_word_1 #x3fe0000000000000))
                 (not a!4)
                 (= abi_word_1 #x0000000000000000)
                 a!10
                 (not (or (not a!11) (= abi_word_0 #x0000000000000005)))))
      (a!71 (and (not (= abi_word_1 #x8000000000000000))
                 (= abi_word_2 #x8000000000000000)
                 a!2
                 (not (= abi_word_1 #x3fe0000000000000))
                 (not a!4)
                 (= abi_word_1 #x0000000000000000)
                 (not a!10)
                 (not (or (not a!11) (= abi_word_0 #x0000000000000005)))))
      (a!72 (and (not (= abi_word_1 #x8000000000000000))
                 (= abi_word_2 #x8000000000000000)
                 a!2
                 (not (= abi_word_1 #x3fe0000000000000))
                 a!4
                 (not (= abi_word_1 #x0000000000000000))
                 a!10
                 (not (or (not a!11) (= abi_word_0 #x0000000000000005)))))
      (a!73 (and (not (= abi_word_1 #x8000000000000000))
                 (= abi_word_2 #x8000000000000000)
                 a!2
                 (not (= abi_word_1 #x3fe0000000000000))
                 a!4
                 (not (= abi_word_1 #x0000000000000000))
                 (not a!10)
                 (not (or (not a!11) (= abi_word_0 #x0000000000000005)))))
      (a!74 (and (not (= abi_word_1 #x8000000000000000))
                 (= abi_word_2 #x8000000000000000)
                 a!2
                 (not (= abi_word_1 #x3fe0000000000000))
                 a!4
                 (= abi_word_1 #x0000000000000000)
                 a!10
                 (not (or (not a!11) (= abi_word_0 #x0000000000000005)))))
      (a!75 (and (not (= abi_word_1 #x8000000000000000))
                 (= abi_word_2 #x8000000000000000)
                 a!2
                 (not (= abi_word_1 #x3fe0000000000000))
                 a!4
                 (= abi_word_1 #x0000000000000000)
                 (not a!10)
                 (not (or (not a!11) (= abi_word_0 #x0000000000000005)))))
      (a!76 (and (= abi_word_1 #x8000000000000000)
                 (not (= abi_word_2 #x8000000000000000))
                 a!1
                 (not a!4)
                 a!10
                 (not (or (not a!11) (= abi_word_0 #x0000000000000005)))))
      (a!77 (and (= abi_word_1 #x8000000000000000)
                 (not (= abi_word_2 #x8000000000000000))
                 a!1
                 (not a!4)
                 (not a!10)
                 (not (or (not a!11) (= abi_word_0 #x0000000000000005)))))
      (a!78 (and (= abi_word_1 #x8000000000000000)
                 (not (= abi_word_2 #x8000000000000000))
                 a!1
                 a!4
                 a!10
                 (not (or (not a!11) (= abi_word_0 #x0000000000000005)))))
      (a!79 (and (= abi_word_1 #x8000000000000000)
                 (not (= abi_word_2 #x8000000000000000))
                 a!1
                 a!4
                 (not a!10)
                 (not (or (not a!11) (= abi_word_0 #x0000000000000005)))))
      (a!80 (and (= abi_word_1 #x8000000000000000)
                 (not (= abi_word_2 #x8000000000000000))
                 (= ((_ extract 63 62) abi_word_2) #b00)
                 (bvule ((_ extract 61 0) abi_word_2)
                        #b11111111100000000000000000000000000000000000000000000000000000)
                 (not (= abi_word_2 #x3fe0000000000000))
                 (not a!4)
                 a!10
                 (not (or (not a!11) (= abi_word_0 #x0000000000000005)))))
      (a!81 (and (= abi_word_1 #x8000000000000000)
                 (not (= abi_word_2 #x8000000000000000))
                 (= ((_ extract 63 62) abi_word_2) #b00)
                 (bvule ((_ extract 61 0) abi_word_2)
                        #b11111111100000000000000000000000000000000000000000000000000000)
                 (not (= abi_word_2 #x3fe0000000000000))
                 (not a!4)
                 (not a!10)
                 (not (or (not a!11) (= abi_word_0 #x0000000000000005)))))
      (a!82 (and (= abi_word_1 #x8000000000000000)
                 (not (= abi_word_2 #x8000000000000000))
                 (= ((_ extract 63 62) abi_word_2) #b00)
                 (bvule ((_ extract 61 0) abi_word_2)
                        #b11111111100000000000000000000000000000000000000000000000000000)
                 (not (= abi_word_2 #x3fe0000000000000))
                 a!4
                 a!10
                 (not (or (not a!11) (= abi_word_0 #x0000000000000005)))))
      (a!83 (and (= abi_word_1 #x8000000000000000)
                 (not (= abi_word_2 #x8000000000000000))
                 (= ((_ extract 63 62) abi_word_2) #b00)
                 (bvule ((_ extract 61 0) abi_word_2)
                        #b11111111100000000000000000000000000000000000000000000000000000)
                 (not (= abi_word_2 #x3fe0000000000000))
                 a!4
                 (not a!10)
                 (not (or (not a!11) (= abi_word_0 #x0000000000000005)))))
      (a!84 (and (= abi_word_1 #x8000000000000000)
                 (= abi_word_2 #x8000000000000000)
                 (not a!4)
                 a!10
                 (not (or (not a!11) (= abi_word_0 #x0000000000000005)))))
      (a!85 (and (= abi_word_1 #x8000000000000000)
                 (= abi_word_2 #x8000000000000000)
                 (not a!4)
                 (not a!10)
                 (not (or (not a!11) (= abi_word_0 #x0000000000000005)))))
      (a!86 (and (= abi_word_1 #x8000000000000000)
                 (= abi_word_2 #x8000000000000000)
                 a!4
                 a!10
                 (not (or (not a!11) (= abi_word_0 #x0000000000000005)))))
      (a!87 (and (= abi_word_1 #x8000000000000000)
                 (= abi_word_2 #x8000000000000000)
                 a!4
                 (not a!10)
                 (not (or (not a!11) (= abi_word_0 #x0000000000000005))))))
(let ((a!88 (or a!12
                (and (not (= abi_word_1 #x8000000000000000))
                     (not (= abi_word_2 #x8000000000000000))
                     a!1
                     a!3
                     (not a!4)
                     a!5
                     a!10
                     (or (not a!11) (= abi_word_0 #x0000000000000005)))
                a!13
                (and (not (= abi_word_1 #x8000000000000000))
                     (not (= abi_word_2 #x8000000000000000))
                     a!1
                     a!3
                     (not a!4)
                     a!5
                     (not a!10)
                     (or (not a!11) (= abi_word_0 #x0000000000000005)))
                a!14
                a!15
                a!16
                a!17
                a!18
                (and (not (= abi_word_1 #x8000000000000000))
                     (not (= abi_word_2 #x8000000000000000))
                     a!1
                     a!3
                     a!4
                     a!5
                     a!10
                     (or (not a!11) (= abi_word_0 #x0000000000000005)))
                a!19
                (and (not (= abi_word_1 #x8000000000000000))
                     (not (= abi_word_2 #x8000000000000000))
                     a!1
                     a!3
                     a!4
                     a!5
                     (not a!10)
                     (or (not a!11) (= abi_word_0 #x0000000000000005)))
                a!20
                a!21
                a!22
                a!23
                a!24
                (and (not (= abi_word_1 #x8000000000000000))
                     (not (= abi_word_2 #x8000000000000000))
                     a!1
                     a!2
                     (not (= abi_word_1 #x3fe0000000000000))
                     (not a!4)
                     a!5
                     a!10
                     (or (not a!11) (= abi_word_0 #x0000000000000005)))
                a!25
                (and (not (= abi_word_1 #x8000000000000000))
                     (not (= abi_word_2 #x8000000000000000))
                     a!1
                     a!2
                     (not (= abi_word_1 #x3fe0000000000000))
                     (not a!4)
                     a!5
                     (not a!10)
                     (or (not a!11) (= abi_word_0 #x0000000000000005)))
                a!26
                a!27
                a!28
                a!29
                a!30
                (and (not (= abi_word_1 #x8000000000000000))
                     (not (= abi_word_2 #x8000000000000000))
                     a!1
                     a!2
                     (not (= abi_word_1 #x3fe0000000000000))
                     a!4
                     a!5
                     a!10
                     (or (not a!11) (= abi_word_0 #x0000000000000005)))
                a!31
                (and (not (= abi_word_1 #x8000000000000000))
                     (not (= abi_word_2 #x8000000000000000))
                     a!1
                     a!2
                     (not (= abi_word_1 #x3fe0000000000000))
                     a!4
                     a!5
                     (not a!10)
                     (or (not a!11) (= abi_word_0 #x0000000000000005)))
                a!32
                a!33
                a!34
                a!35
                a!36
                (and (not (= abi_word_1 #x8000000000000000))
                     (not (= abi_word_2 #x8000000000000000))
                     (= ((_ extract 63 62) abi_word_2) #b00)
                     (bvule ((_ extract 61 0) abi_word_2)
                            #b11111111100000000000000000000000000000000000000000000000000000)
                     (not (= abi_word_2 #x3fe0000000000000))
                     a!3
                     (not a!4)
                     a!5
                     a!10
                     (or (not a!11) (= abi_word_0 #x0000000000000005)))
                a!37
                (and (not (= abi_word_1 #x8000000000000000))
                     (not (= abi_word_2 #x8000000000000000))
                     (= ((_ extract 63 62) abi_word_2) #b00)
                     (bvule ((_ extract 61 0) abi_word_2)
                            #b11111111100000000000000000000000000000000000000000000000000000)
                     (not (= abi_word_2 #x3fe0000000000000))
                     a!3
                     (not a!4)
                     a!5
                     (not a!10)
                     (or (not a!11) (= abi_word_0 #x0000000000000005)))
                a!38
                a!39
                a!40
                a!41
                a!42
                (and (not (= abi_word_1 #x8000000000000000))
                     (not (= abi_word_2 #x8000000000000000))
                     (= ((_ extract 63 62) abi_word_2) #b00)
                     (bvule ((_ extract 61 0) abi_word_2)
                            #b11111111100000000000000000000000000000000000000000000000000000)
                     (not (= abi_word_2 #x3fe0000000000000))
                     a!3
                     a!4
                     a!5
                     a!10
                     (or (not a!11) (= abi_word_0 #x0000000000000005)))
                a!43
                (and (not (= abi_word_1 #x8000000000000000))
                     (not (= abi_word_2 #x8000000000000000))
                     (= ((_ extract 63 62) abi_word_2) #b00)
                     (bvule ((_ extract 61 0) abi_word_2)
                            #b11111111100000000000000000000000000000000000000000000000000000)
                     (not (= abi_word_2 #x3fe0000000000000))
                     a!3
                     a!4
                     a!5
                     (not a!10)
                     (or (not a!11) (= abi_word_0 #x0000000000000005)))
                a!44
                a!45
                a!46
                a!47
                a!48
                (and (not (= abi_word_1 #x8000000000000000))
                     (not (= abi_word_2 #x8000000000000000))
                     (= ((_ extract 63 62) abi_word_2) #b00)
                     (bvule ((_ extract 61 0) abi_word_2)
                            #b11111111100000000000000000000000000000000000000000000000000000)
                     (not (= abi_word_2 #x3fe0000000000000))
                     a!2
                     (not (= abi_word_1 #x3fe0000000000000))
                     (not a!4)
                     a!5
                     a!10
                     (or (not a!11) (= abi_word_0 #x0000000000000005)))
                a!49
                (and (not (= abi_word_1 #x8000000000000000))
                     (not (= abi_word_2 #x8000000000000000))
                     (= ((_ extract 63 62) abi_word_2) #b00)
                     (bvule ((_ extract 61 0) abi_word_2)
                            #b11111111100000000000000000000000000000000000000000000000000000)
                     (not (= abi_word_2 #x3fe0000000000000))
                     a!2
                     (not (= abi_word_1 #x3fe0000000000000))
                     (not a!4)
                     a!5
                     (not a!10)
                     (or (not a!11) (= abi_word_0 #x0000000000000005)))
                a!50
                a!51
                a!52
                a!53
                a!54
                (and (not (= abi_word_1 #x8000000000000000))
                     (not (= abi_word_2 #x8000000000000000))
                     (= ((_ extract 63 62) abi_word_2) #b00)
                     (bvule ((_ extract 61 0) abi_word_2)
                            #b11111111100000000000000000000000000000000000000000000000000000)
                     (not (= abi_word_2 #x3fe0000000000000))
                     a!2
                     (not (= abi_word_1 #x3fe0000000000000))
                     a!4
                     a!5
                     a!10
                     (or (not a!11) (= abi_word_0 #x0000000000000005)))
                a!55
                (and (not (= abi_word_1 #x8000000000000000))
                     (not (= abi_word_2 #x8000000000000000))
                     (= ((_ extract 63 62) abi_word_2) #b00)
                     (bvule ((_ extract 61 0) abi_word_2)
                            #b11111111100000000000000000000000000000000000000000000000000000)
                     (not (= abi_word_2 #x3fe0000000000000))
                     a!2
                     (not (= abi_word_1 #x3fe0000000000000))
                     a!4
                     a!5
                     (not a!10)
                     (or (not a!11) (= abi_word_0 #x0000000000000005)))
                a!56
                a!57
                a!58
                a!59
                a!60
                (and (not (= abi_word_1 #x8000000000000000))
                     (= abi_word_2 #x8000000000000000)
                     a!3
                     (not a!4)
                     (not (= abi_word_1 #x0000000000000000))
                     a!10
                     (or (not a!11) (= abi_word_0 #x0000000000000005)))
                a!61
                (and (not (= abi_word_1 #x8000000000000000))
                     (= abi_word_2 #x8000000000000000)
                     a!3
                     (not a!4)
                     (not (= abi_word_1 #x0000000000000000))
                     (not a!10)
                     (or (not a!11) (= abi_word_0 #x0000000000000005)))
                a!62
                (and (not (= abi_word_1 #x8000000000000000))
                     (= abi_word_2 #x8000000000000000)
                     a!3
                     (not a!4)
                     (= abi_word_1 #x0000000000000000)
                     a!10
                     (or (not a!11) (= abi_word_0 #x0000000000000005)))
                a!63
                (and (not (= abi_word_1 #x8000000000000000))
                     (= abi_word_2 #x8000000000000000)
                     a!3
                     (not a!4)
                     (= abi_word_1 #x0000000000000000)
                     (not a!10)
                     (or (not a!11) (= abi_word_0 #x0000000000000005)))
                a!64
                (and (not (= abi_word_1 #x8000000000000000))
                     (= abi_word_2 #x8000000000000000)
                     a!3
                     a!4
                     (not (= abi_word_1 #x0000000000000000))
                     a!10
                     (or (not a!11) (= abi_word_0 #x0000000000000005)))
                a!65
                (and (not (= abi_word_1 #x8000000000000000))
                     (= abi_word_2 #x8000000000000000)
                     a!3
                     a!4
                     (not (= abi_word_1 #x0000000000000000))
                     (not a!10)
                     (or (not a!11) (= abi_word_0 #x0000000000000005)))
                a!66
                (and (not (= abi_word_1 #x8000000000000000))
                     (= abi_word_2 #x8000000000000000)
                     a!3
                     a!4
                     (= abi_word_1 #x0000000000000000)
                     a!10
                     (or (not a!11) (= abi_word_0 #x0000000000000005)))
                a!67
                (and (not (= abi_word_1 #x8000000000000000))
                     (= abi_word_2 #x8000000000000000)
                     a!3
                     a!4
                     (= abi_word_1 #x0000000000000000)
                     (not a!10)
                     (or (not a!11) (= abi_word_0 #x0000000000000005)))
                a!68
                (and (not (= abi_word_1 #x8000000000000000))
                     (= abi_word_2 #x8000000000000000)
                     a!2
                     (not (= abi_word_1 #x3fe0000000000000))
                     (not a!4)
                     (not (= abi_word_1 #x0000000000000000))
                     a!10
                     (or (not a!11) (= abi_word_0 #x0000000000000005)))
                a!69
                (and (not (= abi_word_1 #x8000000000000000))
                     (= abi_word_2 #x8000000000000000)
                     a!2
                     (not (= abi_word_1 #x3fe0000000000000))
                     (not a!4)
                     (not (= abi_word_1 #x0000000000000000))
                     (not a!10)
                     (or (not a!11) (= abi_word_0 #x0000000000000005)))
                a!70
                (and (not (= abi_word_1 #x8000000000000000))
                     (= abi_word_2 #x8000000000000000)
                     a!2
                     (not (= abi_word_1 #x3fe0000000000000))
                     (not a!4)
                     (= abi_word_1 #x0000000000000000)
                     a!10
                     (or (not a!11) (= abi_word_0 #x0000000000000005)))
                a!71
                (and (not (= abi_word_1 #x8000000000000000))
                     (= abi_word_2 #x8000000000000000)
                     a!2
                     (not (= abi_word_1 #x3fe0000000000000))
                     (not a!4)
                     (= abi_word_1 #x0000000000000000)
                     (not a!10)
                     (or (not a!11) (= abi_word_0 #x0000000000000005)))
                a!72
                (and (not (= abi_word_1 #x8000000000000000))
                     (= abi_word_2 #x8000000000000000)
                     a!2
                     (not (= abi_word_1 #x3fe0000000000000))
                     a!4
                     (not (= abi_word_1 #x0000000000000000))
                     a!10
                     (or (not a!11) (= abi_word_0 #x0000000000000005)))
                a!73
                (and (not (= abi_word_1 #x8000000000000000))
                     (= abi_word_2 #x8000000000000000)
                     a!2
                     (not (= abi_word_1 #x3fe0000000000000))
                     a!4
                     (not (= abi_word_1 #x0000000000000000))
                     (not a!10)
                     (or (not a!11) (= abi_word_0 #x0000000000000005)))
                a!74
                (and (not (= abi_word_1 #x8000000000000000))
                     (= abi_word_2 #x8000000000000000)
                     a!2
                     (not (= abi_word_1 #x3fe0000000000000))
                     a!4
                     (= abi_word_1 #x0000000000000000)
                     a!10
                     (or (not a!11) (= abi_word_0 #x0000000000000005)))
                a!75
                (and (not (= abi_word_1 #x8000000000000000))
                     (= abi_word_2 #x8000000000000000)
                     a!2
                     (not (= abi_word_1 #x3fe0000000000000))
                     a!4
                     (= abi_word_1 #x0000000000000000)
                     (not a!10)
                     (or (not a!11) (= abi_word_0 #x0000000000000005)))
                a!76
                (and (= abi_word_1 #x8000000000000000)
                     (not (= abi_word_2 #x8000000000000000))
                     a!1
                     (not a!4)
                     a!10
                     (or (not a!11) (= abi_word_0 #x0000000000000005)))
                a!77
                (and (= abi_word_1 #x8000000000000000)
                     (not (= abi_word_2 #x8000000000000000))
                     a!1
                     (not a!4)
                     (not a!10)
                     (or (not a!11) (= abi_word_0 #x0000000000000005)))
                a!78
                (and (= abi_word_1 #x8000000000000000)
                     (not (= abi_word_2 #x8000000000000000))
                     a!1
                     a!4
                     a!10
                     (or (not a!11) (= abi_word_0 #x0000000000000005)))
                a!79
                (and (= abi_word_1 #x8000000000000000)
                     (not (= abi_word_2 #x8000000000000000))
                     a!1
                     a!4
                     (not a!10)
                     (or (not a!11) (= abi_word_0 #x0000000000000005)))
                a!80
                (and (= abi_word_1 #x8000000000000000)
                     (not (= abi_word_2 #x8000000000000000))
                     (= ((_ extract 63 62) abi_word_2) #b00)
                     (bvule ((_ extract 61 0) abi_word_2)
                            #b11111111100000000000000000000000000000000000000000000000000000)
                     (not (= abi_word_2 #x3fe0000000000000))
                     (not a!4)
                     a!10
                     (or (not a!11) (= abi_word_0 #x0000000000000005)))
                a!81
                (and (= abi_word_1 #x8000000000000000)
                     (not (= abi_word_2 #x8000000000000000))
                     (= ((_ extract 63 62) abi_word_2) #b00)
                     (bvule ((_ extract 61 0) abi_word_2)
                            #b11111111100000000000000000000000000000000000000000000000000000)
                     (not (= abi_word_2 #x3fe0000000000000))
                     (not a!4)
                     (not a!10)
                     (or (not a!11) (= abi_word_0 #x0000000000000005)))
                a!82
                (and (= abi_word_1 #x8000000000000000)
                     (not (= abi_word_2 #x8000000000000000))
                     (= ((_ extract 63 62) abi_word_2) #b00)
                     (bvule ((_ extract 61 0) abi_word_2)
                            #b11111111100000000000000000000000000000000000000000000000000000)
                     (not (= abi_word_2 #x3fe0000000000000))
                     a!4
                     a!10
                     (or (not a!11) (= abi_word_0 #x0000000000000005)))
                a!83
                (and (= abi_word_1 #x8000000000000000)
                     (not (= abi_word_2 #x8000000000000000))
                     (= ((_ extract 63 62) abi_word_2) #b00)
                     (bvule ((_ extract 61 0) abi_word_2)
                            #b11111111100000000000000000000000000000000000000000000000000000)
                     (not (= abi_word_2 #x3fe0000000000000))
                     a!4
                     (not a!10)
                     (or (not a!11) (= abi_word_0 #x0000000000000005)))
                a!84
                (and (= abi_word_1 #x8000000000000000)
                     (= abi_word_2 #x8000000000000000)
                     (not a!4)
                     a!10
                     (or (not a!11) (= abi_word_0 #x0000000000000005)))
                a!85
                (and (= abi_word_1 #x8000000000000000)
                     (= abi_word_2 #x8000000000000000)
                     (not a!4)
                     (not a!10)
                     (or (not a!11) (= abi_word_0 #x0000000000000005)))
                a!86
                (and (= abi_word_1 #x8000000000000000)
                     (= abi_word_2 #x8000000000000000)
                     a!4
                     a!10
                     (or (not a!11) (= abi_word_0 #x0000000000000005)))
                a!87
                (and (= abi_word_1 #x8000000000000000)
                     (= abi_word_2 #x8000000000000000)
                     a!4
                     (not a!10)
                     (or (not a!11) (= abi_word_0 #x0000000000000005))))))
  (or (not (or true)) (not a!88))))))))

(check-sat)
