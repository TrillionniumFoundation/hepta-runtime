.text
.global choose_profile
.type choose_profile, %function
choose_profile:
 ubfx x5,x1,#0,#16
 ubfx x6,x1,#16,#16
 mov x11,#-1
 mov w8,#3
 mov w9,w2
 lsr x10,x2,#32
 mul x10,x10,x5
 madd x10,x9,x6,x10
 cmp x9,x0
 csel x7,x10,x11,ls
 csel w8,wzr,w8,ls
 mov w9,w3
 lsr x10,x3,#32
 mul x10,x10,x5
 madd x10,x9,x6,x10
 cmp x9,x0
 csel x10,x10,x11,ls
 cmp x10,x7
 csel x7,x10,x7,lo
 mov w12,#1
 csel w8,w12,w8,lo
 mov w9,w4
 lsr x10,x4,#32
 mul x10,x10,x5
 madd x10,x9,x6,x10
 cmp x9,x0
 csel x10,x10,x11,ls
 cmp x10,x7
 mov w12,#2
 csel w8,w12,w8,lo
 mov w0,w8
 ret
.size choose_profile, .-choose_profile
