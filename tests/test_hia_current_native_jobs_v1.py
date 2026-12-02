"""Owned-FD and evidence-refusal controls for the installed16 consumer.

Generated reports/images below are parser fixtures only. No synthetic success
record qualifies an installation, a native Worker, or a public business job.
"""
from __future__ import annotations

import ast
import base64
import copy
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import select
import signal
import struct
import subprocess
import sys
import tempfile
import time
import types
import unittest
import zlib
from unittest import mock

ROOT = Path(__file__).resolve().parent
CANDIDATE = ROOT / "hia_current_native_jobs_v1.py"
raw = CANDIDATE.read_bytes()
lifecycle = types.ModuleType("installed16_candidate")
lifecycle.__file__ = str(CANDIDATE)
exec(compile(raw, str(CANDIDATE), "exec"), vars(lifecycle))
# Complete original Hepta reader, used only by owned-file refusal controls.
# Source: tools/qualify_hia_mcp_job_control_v1_lifecycle.py
# Gitblob: 18723d4d188f3a27dd4c411a06806b2ccb758b62 (46,106 bytes).
# The frozen pause-component gate is never called or given installed credit.
STRONG_RAW = zlib.decompress(base64.b85decode(
    'c-qx{YjfL1w%~XD3M_8bE}4)tC0mN4HK)q4m5J^+mSa0JdrPB2K_n<41_1^D^|-$J?|WYTM1!K8J3F(k#3sS+)7_^}pFVHIaeQ)@'
    ')$_c`qIBMF(jvOa>L#zsY!R(Dmqk90=4m<4iXv^{X>^;n*U`GpZ_+l4N_cjYMZdg^Zmas!WN+`|br#L5vaPG4$m&saS?7zZY!s!N'
    'Mc$60W^=j1f2+$Tt8WP4NWkNdYj~J9RUM_}Vz18TS-x(ge3f2hO_bJIRA(?f8FO7%i_N@kCJ~OA-K}A!d0X5^`64UZe3|3?(+w=^'
    '<js$JIRMbJF7jnIzn>Qw&AO=4#V9JP7DkQovT0M8`Xc)2^kwun_&KX_1n7T-U18Lltl1O9EH-s|S?Cqxv|)~OXi~#G%Ba0gTljIc'
    '25gosc3$Styef<P$zB}Cd&|07MM<*Uw3|9h5?JfHs&OJP9l}ntx2K-fSL?KHGWC5qFWW+WxlWtwBEM8$`5$;N*|fQC^jlMv>T}ib'
    '*z2^#j%wg{@KrTwvLc(e`dfZgrWzC=$^6pR8>`)YqdvCzO3${f(|LB8&Ohk~_iMo8-rlRTw;$iXeDyJ!Me%jEZqvzio=$$NF2{n@'
    '$<2Pe_ixdgyxiPHFMl|VU`rR#<vk!5Fj?nUd1;8E0RqVuV<H(Gvutp%X0rEV^5>I}$%m7dZ$7|C`_re-VC+S<gzfr$lh@hcCM`BV'
    'r>m@KpzrW_FM>b$lIVhd<0ts1PVun(6(63|byW{kCjq(0fnM7|o!$zVI)m*k)h11v>-6C8h<=}3XLr(E^#;_g);t}zJ3pH=ZL-L2'
    'Mv?xOmzDKxRV^~>>n2}V->%@BUIzZrzm!E@ezICN`G4AAR=Af**;tR}@@S|LnJy9}?*Y;jU^2bSSDV%B=vnmQMRYJ7Mc<47HE=xI'
    's=iMy^Ky}wSIz7#oDEqhoQPNH8jk`T5j^czn<A|vIy3EcU2U$e;S^tI1)bM%bHBn_8=%qrI?c-o9xTQiZ!OMek~c|u*;K`*%?3j{'
    'sBp~TCm==KVmPdWI37jug#Mbu!)OV7h<=CP2n2p<&i9WmhAt9g!%q+i)Hni$K`ceaq!G)iUZn+Kb`cK=f|_}r0cLS6@XsP^<~8s='
    '7=0F<UySH~L=yFA>w80pR`*G|UT5WEP&JbZJ`Ca~unzcgmb`y`_V&$xME}L#UZ1`{dG+z^y?*fO&DqKSIeDeNzCHW#?9H3AzYT|a'
    'lwLfH_b-keM8FTo=4ST9&Y_jlXnvg+3uvQeiqQVhREesR<zmLe51r8hD541ryT^d%v_#exYD3$jU<`PyQN**S=GNKh98e3Lk0Qw-'
    '0D~n!e3`DYAgX#WW4^!r;mz5rzw~0NvwkxN(?}gBY%uwdoPKzJ^5=oWclcbnJSCa|yLF!fPr|1#*j3hM@NM8?8vkI2Y4l>|awL2p'
    'd}Y+>VjaW0TyI)^1f$DpQ!e1rsA^z2Dews;2voOa#{A_tilcAwDkDr=+cm%5(6O8Yj8;zMRR4N=jlAh&ZC?-g=d!5gpBSOY5-fZI'
    'W6aCJ(c$6KBh4dW<o#&OLkwM9$PGmBjyp@f1mK^%)3ve4l)AY9c^%)*q5`NY@VnY&ZfD`Ui{Gm{yNxch`wI3dZyQE)93&XH(L%H}'
    'L^`l9ydWLu{?y$%2@W-nfKe4ib(_ew(9C{JizeG~4B6h9e*?yN+gJi4-9>QClvhAcApXG>7A-eLL7X4uo4CU`VQw%>xUp!?#46}J'
    'Fo}E)Pk=ov5T(pv+)bv@eZB;}-9;c|X-2IA*r5@_2nue$KIFiK3Esjz<O7_UW_9Wdaymrfz*$=t;|l8rGJ(<Gdf<$LfGoN+l0dp?'
    'uYt9;_x@&~G+qGP32j)u3<xNSjo=mRZq9sD3oA#l8LwP-rMUme*X_FtUVVB(usRLRoWu86hhE%HYN6-I{bZ=&1wi>6^Hk$wJ?EGv'
    '4G-wwp8Wuhj$PbYX<;;8F$6_nKcBrm83Y;=tvy&m_bp86GLAtv00zo@&gL~FBSWhZ%=_}b%^DbkPBje45;sjsi{?Eu35~x*6{D~O'
    'FC-LmOZO58Y{R^$nk;yoB6Zk6VDcGi-q~VcNe06mAhP_uDf8bqSyEm827Q4`=C$gqsN%D%21fgo-2(x(*@}faXnWjY+t5ad#-bcq'
    'C+*)qoV_Kr7X<DG&K7FlbfePnfHB|*P3%b+=KvB33kS9}8~V{!BT!TI)QJ6^wFsgCHUhx$pY<swK``A%LkER8u?ZRsngI>N%S{M_'
    '$#qqInmOAr?5xtvY=je)MXz&SuB-656Ca*~j3~{~tdV5Jav&Z4EqckO8&QMNtO0v)hpN<ZberZa?K<o5Ak2^r2leMqSzTtu|7x^o'
    'B;Y=r{`up{`=8-<zfN!Rs-8rrZIrF>mM<&N@k{93=JV)s)8r*+zcANkQ?vjkYO{JpD*4M-f0^vD$gx1&(V?86)d7^=L45iA;9$ys'
    'mea%Ra`~N*3kiB4G=6skauG@?bA5*>P53hY``vfTlQ%#9{cd^y|L^1fD8SJegYR8-_pO*HKyjIW8pJPt`swtSUw%3LiT;3^bTEpJ'
    ';QxIP?CzeybbbITJ9-A+=s)~)ctoxE!E`(HQv?owVuE<cT?p>f`NZ-C|NU(G{n5@)r*}uszI%3ZcnIK+^rX~(`$t3Q%qU}OL2^yl'
    ';Fi^L2C};~kY~2o@yN*G8#-#WYJaZS>jhrf3NmtCG9Vc<qPE9GYBq2LmrLMzvh%=lHwErJ8HXl6)7Ovic@Y0rT_$1>N^bU(bg{}C'
    'G*aq?IUptp%|1z@nUU$;-y4`F{qEYzCiEPMlp%nCOm?_|?ub`#l8hn)GrP;?1C%QeVT4LOCSU=7jp2g^u*iX9BrYyB1L#F&KMs|E'
    'Q<buo*f}gbuF%3|wYVSfS@kXleux^`Am-0NYM&p5{Dg@SxXI!bYy#|i?9oC)hSPGc4QaSaT)x<pwIvxu<wd@ri$x}gOvS*D+NvsK'
    'Hu13UmMDPB*>|ABHxV||-h}@doSUX%P$4yLcs|uEwXWvC#}Y-<up|0#RFx&;VZ(R`q8ROQE|L{XCj)Bw1SlUQig-w>U&1Vjo55{a'
    'Ag<HfbNGK!gJ1zlT0D&L%pM$H0QD7lJ8*G}ED$>mqd(2y5VDaO24Y!%*rQPc>QTF0sFj)HJtyljuy#7;E{;FPYZBhpB&o3=*Bxs_'
    'E38|z0Fo@&(ge@<zwemFE}=6tv5@zqxo@8Ez4HW!c~PyNU?af1!dRQ#@mR290}#Q)E=s1|L~j(Dcn9V(wKZ&yyTx(*9_?}|TkjV{'
    'J<+?<*KqIgMCb@_TC(NCX<8JSI0Voq0b7!>QLkfJoJKF`hSCF~!mJFQv{62x?)fTEhwuzr#jUs?JxDLpMQ&$ng`L9Q!ga5#;p{+x'
    'Z70jB?6(@$XiPI{r`3%_eGeNSLlBJhk#<^{RQx4{^#=dXE+#?W(j|tlt_?zKM4f4GIY0`(W{GSta&Ik`n0Uo6_{;%q{pktN6siVB'
    '%mT^t3V0w{#ZVk0?~sf!u|WMuYC0;bE&82+wO*0s;SM0<?SoKdUC1uk=$xwEUS+H0!hlnosJ8~D74K$56r*A9W+?+h2cx=&(4nP}'
    '(sWD%oO1)elQU~Ve{+*jWO-~Ju|e`Eu6@Eh(^kl7(C}j#257)*!IJ6BJ@R3b6|L)kM*D|k|2(uVLUm?oUqp388qv~HzFG+@vUfE8'
    'GLxh>-#K&LZln~%TlPtpxBZJ)DIc{2Fo{qzBSN{BM4K2b10ip9cuOB4Q38Uy9xzO6o0Dv)q5%>OgquX<jzvNcM!m2p0*12*z+=$='
    'fU~{(8Sk<3I&=IQ96JDda2*8VU%7wunx!rDPOl{|pzTJBRz0>x-l%}ZQHxzWTCB7|&M+mkoOb7{>~y9bxrt*!8``{xRHK-<qtlK('
    '!Ci>W9B2$$vPB$_wuHZnO{1-oeWFy{V?@I%khKqVzIxj&|8(i@*k?QfqR$5BSk1%%zyf7j&#!@0770dd)C;;(U`SN^*ks!kBmbHf'
    '`2x*ccupmngN!E<g<x3s%|1H4=GPp{67djX0#Q;V|DKS$m`(=(2IXObCkpm_EE609tTDHpp#90|?0Ar+gZ+@qej{c2<4z+za$b(2'
    'MCtovbhG9(0vYz%^PrimJGiT|G@vtb8#-5?W7HuMAzq+5`pP7VH=~-i{#`xcCJ!B<8C~~iBajWn-3KMaco|Vsnz{rg2&C_zj`@0u'
    '-a<jX!lk{DY}6Eft@I{V4!Z~;YdY=e@WR23Am-e`$%WdJa~n6zl}M{Rk4;Pdu9|d^!#|_$b`eqv)k4(*WpRrt<0C{8Cek;bbMcfS'
    'P%miV-X_`r%`%-PhAe^H9NUrs^u#)KPY=F3>Y=(WdGn0aQf8qOKpSEBhr1bl?PcQ-f3(9yblkQFwViFy`|Odowbd?}%WmsotoG_r'
    '@18p-_Jkg^Em_B!MzI(`&pF^0nFehL1n#VqV%suv!DV-FK}KbE%YlBv?|j=rk=|DuGzSF91<ySV3JrSa*C7kt7}*MsdTgUZnGa}Q'
    '!s;8@-{T$V8N0=HFqm#W$?o!|Z3e^R&UOAE>n5AH<9OlNpfYNzy0tt#_mjNMYWN16sq2YBAy|xd(TnJC|A6;ZIl?C(L^o*CAH;k?'
    'u<ptSm-iztZ{TvpHD-77EW=<3G`s2DmYwnZHMX<Dy(aj6prhKA1ogzUKmA<cGohpNZ6p)z%v0`3-=Gl)D$o{FM{w(b=gDOYcuKTm'
    'gGKb7>#4K<69z&1mVr*Ifk*W3gX^q80Lsh?w3+-?T`HLZB&S+}UF&RBwHf}1ei$8on$}mF6%0daoe7^+DnPPI%X|q46zV{8cup>V'
    '1^GPYXR*uRq@lVr=NJf=7UgCI%58<VV<g5n8OKDO{FVC*mC?DmCc6VUmf$D8Al!`+G+XBf*B8SFH37ZlmOpJI{X%jG|1yf6xt<5a'
    'owCJh%2EhLF0PoP)&ix=%tpLDK?_0L0>rPTDsC`JQ1|lfZfwj(WGGv<U<%QP2aEZkqQzfc64IJ=I?p`Axhz86DAsJ`m+Pu&<+d?f'
    '%?~@bfOIhuICsPgO;MV=t6JF6(Gu>yl9d;Yt}LPoGM|X~H(OZps5}{&KHW{V!J((>>GNj>8!(TN`VgiFHMlfVEF|chk~Zd4c-VD*'
    'C%RFX;&B3EmFl79$eI~<^thb*>2V;S6<uXD5K8&Akhbo&+Z32g<BY-&`eDy+7fyTr?ljqyxjS=y&=0dnH*jAkWmV4gjEOA#pZY;G'
    'EpTt5B7fVMHsRL^u;946iKH}WILcL>@PVeog${<cnpXwNW2{&7Pvj8*Wc%}Yhs=|gst=&3uM|OtCf)X0$yDYxP+S&gz;<XxR1e`_'
    '=V{{3501Rh`RA^BpOxq{uE{ju-8ttmO6Nc*1ay2$NfG09ondGh$fsRkw>640JHWy?f64O*0x~HfI|8#hTs-v2wmL*Xqa~pJF#5F('
    'PA)*$icE1wMns~SmyqQ))@5jO6dfKsJ9z$FxnnYA%=`Q)yFcdGoKB>UJ0i-AE08}?GR0t>|1s0NF%kO_izxFHC<Vx~P!TMP&1&5Y'
    ')Sx4hMiT(h%rKM{#SYlo6y(KbHi$<krX8bDnUxKusie(3&n0+p!gS-gEWLS>3mN^oG2N*|nrxuE%wnSFPzNm%aWDO~a~wmRJv<D('
    '3)K6$%WK5!rZM*zfId>=3?e2CLu8;gt#UT|r}KHXMgr5oX?&(WOIg>r;M>-uN?H8VJWbXeNsw5dY2g@6EO394Xl)I&dx7o+0(3hQ'
    '=(9hlL>=xDsU$D|{K4du^n_v-@jF?&6{pg%>RRjD^NiD-8LCdg65~%Gw4-i{KojbawE6r~6I*h>u^N+On^c+OuA9?%$1jFH7qW1z'
    'kf2voR#8!*K)~`M5lA7)Zn#jv07Z4y8Cp}$(fN*ifb&%pqZovu73|FiUeu<|r#SqR8o>9+b9BOmnS_dK-OBW+iI&!k)W_!*9nRE%'
    '&MngIuuHex)S+4Ft>{(0!rIm3`;H_hpo9r8Wps0sYDpWwm$IT;bH6y3z&4_k$vdl(ESQ;&xZp+@VXMgUcq>hYLvIzGdb0|WYp0Dv'
    'wLaO(`aR@Hyn*&z>FZMbC7}7Zq?=Rp&`AE>PB(Pu$J{bNK05Y@8d!p);W8{HNdvN(Xw|2~fNZO-x=}EeOFsL?OD$r1{FpmAoY?JX'
    '33N}Qklf;NE(eku9`>aIk<W?LX4x#M+SGI9uyVH7sI}G#)WFI#ti5gx`K1FXYo>*jvPRydgnXE0E*PLS+`XeZKz1i><}Hc=xdoRC'
    '=99|>ataHkZ8F0PC%elLGZMg{S8S((SUJog`_z`J$u?Pqy_1UHK|}AD283ia?{1`*n7z_@UBPqq*`;%sV3T{(w(ms|M0XCjYR;z@'
    'Bku?p$ZG!Ep!#ccfbU<7tOIF>K`@_B(q&86$UpBc?8?6OMI;kcHn>L!G3e9&Cs310v#0c-C(QTfo2IQ67GcrCoG`PXliQeVS%($V'
    'nlk=rH-&8=8d@A38-?+b_Xrx)TgxVawvG`==A&&-JB-!6oOmPjy{7vZV~oLn$FX7GvB-bKyWv}|tsqW2nh%ZoaEG1HKX9;*w`7@E'
    'wDtwrDwOl?dULe5h0QOtui6Qdu<6`3@W$3=a@LKu6Z$3++6d|{s&#B_j(IL{^)_Stgce6#n68d!BqTF}*4}AuN|X0wNZj<q>@f$w'
    'YC%S=(5%ku&r(t1Gh1x$J<<VViOoMP$&MO@OiS7ler%gFN1iRk@@X){uF&Wwx!cCM<36L^gTuSU9iq)p*$o1pX9FQ`$1}oZK$2Vd'
    'sk${W7pLVS!|NU<Roru|qZZ|jIHw?wq7t*HRJ=Key+xLm4KUuS%uM{Q71AwJ>2oCD0dm7Z=uR2<R%i>1q0~o0T?dXmNJB7`xI=%-'
    '4)1_4N9|D{Avs$^>X7`S;2d>N!!d{SBIM#E=E~9Yi0z@5{a`sNk=mZntmIPiS*6Hq#>fY7mvJ}W!ry)3W)~c)<~`<l+w-twU}V?3'
    'jIADy%y}TL0YZ&7)Vi9GWD}q)YCF$v^A>ZiM(RUQi?aJlJGCb!+sH2LGjhIdgURj2z8l79W_*v0<ll}4q~P$+W11o#f&GK$-P{Lm'
    'M%x0v8|6-kyGnzDwpZ=7=fS!~cRyzVVK&vKlzgiFBTS_d(2{m`Rl<ppWHqNf<pV*d-*uN!^qi7MJi%{)qA*VM>EW|y&kmkGJ={M$'
    'e17!&yXmv%Y$>w`nMGsH$eT#IUC6QtAP)%Sf%W7mtAD$6es<x|voQM$34846ba=eagAS&h1heU|r;~Kqw;w(2K04$_dx2^XstL^b'
    '1?=@SnNIcpVRJ;sibEM5QODMkuDNEAQ^`stIZ`&HD&>@|)*xP0n|7_^A>2SkbBy&lw4nxg8>bYLc}t9`zBO6fSWTS_YVO>vE@N`9'
    '-GDHu=J|wYXO2nLw3dTIqYBv=h0n5QD&$)tQ=Eb;R{gCWuwkzYP4(N&hZgqZDYo{9CL%z-avshUkdZkK2NS!i8N45Nm>cOP>iVYy'
    'e9&>g+lOOvSgF5P&Nc~!V&Ne~1bTU#Z4eyhD_~9(2!yT3!_&KS)|!!>@roZ~Xl`ddWr>O++d4OCE63C{eQbVk8O&Q;6O4l0&`Gu_'
    'Kb0Us#E<$1)tRX?DkDY}%>WddFLmgf=)@xor%C1Z!QB)avKrXFZvn|E)pfA=hWNbNWK-sM$*Kt*J-fSO3wK0kyn<fL+_Cg`)n@-9'
    'e5PFN+0$_bG{@I!a)DvD_OP8HoH_kz){$57Ua|pt8{}~B4(q?n(09V#b1e7gC7u!!#0`uX1r~FM%RWolR)oSg9spJdv$~E04Bf20'
    'sIEA{6K2j(#F^A&8ES`9f`f6C_~jvJS8$<aATJtNq4OZ^u<~5vHr0uG+lOfG0T+v%Mgb|P#JUb%>n>+-j3g}I4Fs(i`US9ng3cw)'
    'fp9bpW-S<QsO(Tu#sKcED{X&rWjv#zY4ZrHXhv{$Wp2=h2SLf$5~v^5a)LszFGABuT{+hX#vxtEcx0$R31h1|nofNTYfWj3InRxC'
    ';A>41k1!lnkc<O0!MaAS_M}ZetmB#(+_3sPVg-a;S!^zGRUhrIQjdMFlWd3uz|nb(zl)zf1Q~{9^-)l|s*VO_{}gtDB`RXYz%v`l'
    '29*U)xya%2r!PZ61mBd$wi@uzFAyZ^LUKfs`E@q`MErzfHI%_N`8`dPsWHI{qtZeJK+o&6xlSlQHCfHqAU)Nlz@%s}@Yh5oq^?1`'
    '9Sjv)vD_m+zj_zlrf5<@mF^x(9O8LZsxO9x<4{UP*0htZlLd4r@{&qC04JWTDq!3gU@^e#!lzmfgZqa)I{+E}q9-ytd_1yLpTC^G'
    'c{8-jj5v$H(kBDCwP&mJZZMrpr~4ysHsj80hTiS#PxgfeflG*WlscSTCuiGW(G)^R*AbSetDVRr6e0+d43P8`3cRl~^t1wgb%`Bk'
    '(QH&=TdwlU?SOaU)|4>hLj&YZC_$qd438soMf&aFPV(B}1<JP`r=`juHqTq7d5PR+7H!#&Zg!{c_b0k!2~ohhT(lNh+GK80B^A&h'
    '`=o8Cbi5TQN^=QYKioPJbfRSqLsLjXPbM@^g67Q6o`OvEGD9hm$M!17v4@C$aqab-2dk2I@l;UOZZI<!+IG|879bGGV$PQfS0Ky^'
    '=((f_g{{=k0ZOg86}syt*<FjiTE}zev_)nIsOxQ*fvC|x3=r7XVQfQ^H#I8OuzzG1Yp@y#U~VL}r@}E8d`7KJby6(sqKI4AiNi^7'
    '$86lV56$HK+m0q;xuvn<Fz}UmRl`w8DaeepD7^WdNlLt5#=K?Byd_%HsScvm&LP8v`3HVrr*hc=xD$#5l^Q5&_IYU>x#8|eV*UNq'
    '{%rw(oTwjw+S@(=%NnDv#N_Hgu%aia8@Du3ke-~xj2i=Z<T4<=LM75lk^tgz%t1!><p8`3F9f>Dy^Xd-i8<AK7Nn8(palb2sq+lZ'
    'Nu4IrS|uG%m5ji#<k>*g7V?r&Kz;x{4K%}%5R#mK&ia@s>OvE-?lz_$V=I4yQ!wn-{CrF)84@K#RoI<IzjNd<iZ`(xq|+VzcO9c_'
    'jSc!`z65+H;`?!$s~=@}J5g&Oa~V0~ja+yZAEXST)hA5lLZNy#t-hO1O;iz1A4{#s0wn^d*<7kHDW|1Fdsfvq7v5xk4MPp4)uBI<'
    'nBE;PH1C)nITT1W3b_Ef!As_e?V^CE%N*}?MM)D;;|2~vQ5GI`z>F5Oh)_RHaG@}!8WhJ1w`?JXU@HX=VBO=HQqfNQfV3`t)qwq@'
    'Jn7Z!2C*H|V|8>QeMVaOvzy41EwI_Hn$>nMeinz6K*YegQaI>jTuAvuG%r|5AMECJHU=@&S1eT*7T6LzhW-8Mc}I9vI(a8=Xj>JF'
    '{;)Az>twUW%=&?0GBcas2<sq<LHF#;__hf<f#s%HMTgS+Q;sM})^&zebeb9E_zDZd{90+rr!CObKKjE8T|tS80b4|yr-|~f*iF>Z'
    '*7ty|GBJBM^D?vWBV6~U+5t5XUJ>3<MhNntS!bdilajT#jO!u@Re>Q|nc3XL1R#zg4D%uVY-_U+e9_1fQDSEMDt!w@Qo))g{_Ct*'
    '18HeG736Mf>V)<4_NW{-=Z=EsRtlTd&|$oqhsiC^?S{inC&h=46dzVUYA$TGmU@J;C?=yvcx%Unt+PUd(V!|QWy=BdO+Nkshc4_1'
    'HPM1_Aa5|(uETX`%B%T$jM&1=_2EddCcWm7g_1rR!9IFnJ@=C7t9-Cj6Ok;hz+_h`7b*$7PGrosl(CNE9P9V9;G0I!&XG0^*;mNQ'
    '>C<m~dkx$Xq_1L;{Ju#GdeMw-jP@IOfs6{=nHMR#ReIs65~>Mj5C?%;rX43NT*v6iYi?lr-+W`A!wwV2teP9jkiWVasWU)gq}mpI'
    '3R*MDg{a%cDnTXD{!01Dhb+eg818y5i_t)UEa0$H#ZCj5GV(3cmi}dqF*}<zeSOgOjS-skxsZY#Wz5zoi8XG}(g!zjq{@Afqen@c'
    'stO7X%(3B8-A*{llEa$RR0l<RnH57jnyy$-C(T8uh4*`p_~+L2)=cGZT!#X;gS(s7PUN)7QfHw|KuxfureRU1Z%;plHQ?<9K9!^M'
    'ul(*ONz^)+9vqJM_s0i^cB;NmU0&vGj;}LeU9+32Z!LJzP{6jwNcH#kCof<B2b}eQacck2Uk>S30$2ak9|0Leq~RIoE^S`uw}dG4'
    'vKh^@NqD10DaOXn`^Qiet-*gbYM`z3xj03nlb=U~JQ!m5;Gu)!GBx=UF|aR0r;J(jTY@%OVIH75CnNhXSXKGt6n$&^ymc|ZP$>;Z'
    'e&ze@bBvc3FauoV!DJd!atnSjyjSI-s1d0udj?_>wZoLb<_WGTobM8&)ndio0bDd0;#U+qsq^KI4I&;M_WXmC73sR6cPEfKPw0~s'
    'm?bI3Mr#TOr#5hdG#Nc)z_GH=9;-3T-~-J)2Fn<S9Di2pKb}5aJcuGS+$w~qNjcdLOl(0$tSL`-)csWa{MLO%Ln781AqFYcMo{35'
    'JsV)USP-VD1QY@uMq~OCs{3YJ=cwb*gbU$T5CCFOp!y7TlDW|Zby$wnFO!VeKIKQ8!T4%7MW=oN2QtbO_w)j)v~BDBQYv}{3fpM5'
    'FU5;s*(GKNVDhu9$KxBQo+74kUFWLXMetoj)b?E5QWrtANya@M6Dmv1u0lBivQ|^#0jE#Jl>-Glyj^BjIBqXSCLtwknuMhz^-x@E'
    '@GxKmUZ?kB=&%b;cbcgHPi@1|kr|z)`BDLufEJYIP>Z>-FD&&kx#QsW`!IN2a@DDL4q!aJj^FNlO|M`lvZD8oS!cfyJkEi(YG^xM'
    '_y!nCN$oAO!*-}=aOZRBc+uMd=0;5vMk$Dgb{-B$^6zIqBtM+KeSP}&&&k`fkI9c`zrKBq6rg@Qdw25w<;T;rx5>|^AAWxM@zqc9'
    'ZiRi_GpWGQ-krTketrAl*LUyE-hVuKoxo<k{eYigVt;=WHswv51*My|TERU!H<BwbH?j}u7>47mK)d_BO!FeN+1`m{yQ5RWUF?Rv'
    '<EitiUnNQBl?U$0!&~GHC{^=oFUV-S<D_S%wC#qPM|!El$EWPE7!`1!r{^r9%W!OQT)fTQX}dDJOrEpCxAI15LIngY5X#$QJ)<Le'
    '^sM(?MO;3K$|X(r51u|dJo@hW_vz&v#4fvdk_~bDE##t2DdM=jN=wi$wIt!xNrKli^Gn}tDQC$S3WwnDg{0JgMrH}DC{1udcvWHq'
    'LsmyDrYX_uD;R*zBcchK>W`+5n<evhiCX7)vJ^8DQNY}QAWx=?v`r(Jb!~FjxQv}u1W5#+Zgo~w+Dq$*_y!1FQEd<~-fCeD6;F|*'
    'aB4;yHPho8L85e@=(oqJX*y;0RFE>p>gox=g!R;T2XFH1)~`#)Ykfq>(<v^q=$z}2)YYw)LD>E*vR4$yk`qg}RqIWtgQXKrkZQTY'
    'r?M)jSU*&CSWu>D!-pVn92;iD4sl+RuIP!Z#F=f+*}v$lc7o+kP{N!Q>FRQkBA8<=y9vNL^Q8Klw{AhZK*n+K%>ercoCWZCSJA4A'
    '1%UFI#<zt&3oUBA2Q;Gy8&UkDNavq)TqI${dc`weJ2v%OUJomq+YY$nTSH;uI&X*^t!zDYlKr<>i3&18PS@xcop!<(*$;P>CFN#y'
    '$vL$(o{GV<fEc9JJW|t&d_{3*PY)hKvZRc=wQ8^f6et1ti&R39{(;Mt6+w#a4QS$B>r3zbtUz&>yg6YhP)jcQ3UeFI<@GFR5#v;*'
    '{k?7SlIne~dtRJRFC-lNel20$F(y67rieXXS<FxCY)Nlq#^RsqB{fRR@Naw84X*q*X$9wS&Vyd`qX;4GF6v3mOw~oGHOZT#AQBA*'
    'ly_>2)2mpoOo6rr%Y?z9e0mVZj(x4`_;P(CHQ6dHVcH=)DOGG{RdrHFEKICjyvWH<*w(~bDXtRB>c!E5dyk3M1}v2m(7lnISDA%r'
    'Vr7kbA#->6EP_$QLt5VlmY(%W=G`T>Rhvp(DVN`RQ<hiNC1f&!yR>eSs!mj%kD2>cG$_#|qERV;R$c^8yNOutk#lXfr-GF_gcN!O'
    'WFtBqHbvt?V)#(c0L-zC+-8esXfmTTVvDW11}yyHVYr=V_Vdf`s~&X08>crHvD0=nC)ZPG=ZV5~1)Q9I5n`fD3;o7HU1~;dyD?K&'
    'NSG5jF(3eO`acU4Mlw?tA1-L%NMx*lSt6uAnlB^zGNrv$MtoDc)4(bRYh_4Vjt`w#8_t{FA?S0u!$sfsdgC1e*+xB~=T6+&)2WIz'
    '(@wbP3ME8eKhf7J*^}sQ4a!iO+T9v+eHP)bP*;?*OYI7P)1M!P!#{#1y-cPNU0(wUZbwY@l3l-OvE7p92nmvjrI+reG44GkV{Em$'
    'ZP%4Gj_l}03_|Zz%`_$RI)(K-T!px$n(8p%cH@`iSu5$4<4_Z^yluhELUOp)D?20ac$+Y&p`~+!dxcDeX5EPOEWxqP{d-Ij)ZP1i'
    '(!>7rpFUt}kL9vue@4RZp0i~JM<2$}4h-&DxGB4^$@-O}PL8f`Q$pbzNaK-OJK;-=QeKd2enr`eAi%AsGE}Q-hpBV2))vOHU69cx'
    '1%0yAB17CqAF3VM(3Z<?#OVD3OXW`NqeFGO9J)s&zBtHr*e=S&(~WTJX0B0Gl7|!8tER}ZH721Ph|$LJOh0Bm!Z*2Scd;o%rfZ99'
    'jz~%D*7)e$RE0uya05EN$AFHe^)e1H{KKh84|v6%r0(yzwjPP5(E*W|`8bz*G1d`VFmEmwI|_H_O%*6(qC1KtqKI}MY5`c^pcFeY'
    'pA!@HBlxibd?c6&XMt?inuPDWR98kv&afm2qs@nJR|RC-?P`T4!Q??`Wu*)QkoxV<4qWFLsGnlHLW%9`1Xh`8PbasIQj}~9yUMD6'
    'Kk9<CGd=jZb^Bk0ZODOeA<Kx2v_(mF#PWkuRImF!jBnjf^m;6fFYdMKiur=qgr}OQK*-o6xrJqrK#5*VtVqjfQ<^ue=ulWZL5eR$'
    'W)KH<S>4((K-M|$b*4iX<w`eZ<Q@{_Zon`?H74|{7#_CzI$(^QJnv>Qk9psH()?l<Jerugbn1k7!Dsg!hw8?5gU0^I3p&0?XW0HS'
    '50Cr!(QV35&|4m`CNkRfRCTg-Ejv6OH2K&QYNJYRaWML^=gV+oCV}<m%?h1=37H4^opUOfuM-?a;f9(?)V>%c65+pw^7mz$A5U**'
    'Maypf#cGz_d7G4Ex9bK1hSZClhU|jcSp?h4hjysjD(qxaQbMSZi*2qk<-?@D;uopS=x&j~JfS!80r1C;!-BY@77Zy)MOZJsQM;5('
    'ys;8fXfl{nLKm0Qgs-w4$h1@L9>7fF=$q*1*)ZfODPU(fob8)$ECxXiKbiSMKpbZ~fAAO@m(~9}8;pM#Wm*1FbX5sj!!GCX5%t!B'
    '6AtOwy+4QPSm(x+)7chl^9Kgl#a*%${BGw`-2s-D(JkPT(r>!RefM1Mq&(C4?A|w)&`B?D#48JrrW>tEXtKm+RhT#vw~*9O2-$Z~'
    'B|7ez&3v7(?n2JOQ00YSMzj60^*-Cc?scp&pjeWVnG?5yZ7Yo6YY-lYpYK^rK;aa`Ws5j;Oey%GkIDQq486Nw`7WQ4g?xdD)#>p?'
    'm%lmm4vg)V5~t}O5CeJ!|L>LtzKru|B2$cqiPaQ_pt<rJ3(&{<huM!_y)7W<hi*oMZ7)Q33mJy+ucX8<mM2f5eO>gBPS-`Cf1xz<'
    'f6>dh_n7!)$Y2Qr4+Gyu-+%vo0{^?n2%F@)HPm{|^4b;I>9WHC?RNTN0lf>N=ZNm@VpexfsMz27te{^mdH*+>QsdC&pUzQ#EV9K_'
    'hJ+X8E4X+8gP`_H!d#?Bh^$rk;g9oA?3U4!mGA~3Gb}{kPYCeq?qxZ3;}nFad~RMJv^{df>FT|p$*t&Vzo{cso;3*Zu?;3>m=-FO'
    ')Y*fVul^Ev@0m&5_FqY|yS8Lu|H3<?y^Wb8Sj7arl7-!lnl5esf)3EL3u$#cIRsvN+xuh5zS#ZVou!m<SMf%$dpa!cLdRoD#Adg*'
    '7*?=lhs5Zuk#<QE-w>p&GE)3Q==nHA;}39eE{jcbO|O6(cGTJ(Un216iv+e<yU_A>)ARZPD^bX@eww<-esVRv{=sBl_r8lkCCY9o'
    'c3>PWdAZ(DAd`B(t1drp-mfhBbKFhKS`r0vDTm081>V~&Bat)I{B*>S+OQ?~ga_!ODjo2Q&A93YPP(vsRDqmSYk9?eqO;HRO1GN1'
    'cS@!7$Ixp_B*%p-c2k0+ov}v9=?(JyimcG^9{fX7Lb(9Y)<n?m`RtyqV_$<MDcU+~-I?}Q;xoNQUJ>%)7cJMWj)c9P>PYJvn02*j'
    'Kq8=`-u%+j1-?=Y!{2FEUzBjvb61MZ+7l7B@-UOYX;N83)uQ~IO~wTf4p&>kqH!upf1TD1Ct=oC^m+19?x1({i=GEeewHMQYMvxR'
    'tLG$L;Jw0K2Jv{DE><~F?^w+Oi=f`Gv)Ma(`?7G<g~jf7hBVe@#;=0HaT{Mbo2I!Qb5WQt8h*z?@rB3~Zb?As9|Y5Q?>BAko5`|B'
    'ubK&nM_gG==dI#z3(zMLLkUzFQq^!XeJj|_RsNqnZx=V$j*Qww@2G%GG(L^SKbX2~n^oF;8ceI{!GSwVocM$n4)aXXOPDKG_u|+Q'
    '`&WL+ll$iL?(aR7EUh=9@v-36(Q4CRVMFuwSyMnn0}fY8n4@7Za;8A<vcRZ@F=z^Kh{n_=HqCoLA-31|)Iw_d$W=j)hJUzth(6++'
    '!XXMB^#AGX&FlCdUOdEDa@l@sK=F(G5`FlOBmK^kgkHk|{6n&Al&xeIF1zVmlL{U*=0daborz5!^2Ah->-j-k6;>9yZX%U>{Ek++'
    'INUF*B#zU4WJBs!Fms0qga@nN&tqfC0S)`zuRpvweU-d?{qyOE4`_&gb@ubSv$rR2KPK;9e)tgEg?3bFsA~zwVR4J%gj9-v8YPr?'
    'V^!7Jf(3jrNqUt%F|A`qARsRiy{g21agnt=(=n04U&?_W4)#U*d2BZL4m~xn`wpL;YGev!RMd^jQgZ;kDmP)c3)ju^-?m7kAO*I}'
    '#Q6ElqXg}Mr?+^|w&J2svd}O@yC8XGrkNo~CrYjO-}pLTeWEE4hu;Qm&EKqU_DJzX!n|D(&0>xLJxReevi>M=vnb-zmQnL6hTt2T'
    'yu(A+go|RcqlU!gz4cwq=>Kanb>D%w3z^y+MKhGwzrKI@!<!Q)1>R#VdpqeDY7C<hedY|VV}7#(>I{>FQU;TR%B(bvyn9YG3XDas'
    '(|Ja(Z#<6l=Lzf+Trvr?8OW8<Q4947rR>Q?DC=OXt{Njrdsn>8+LbI#FWj`O9NcC^A(v%4JMdp$j|SxU?>71ah7x^I`&;9bZt1LQ'
    'o4%nnG+9L0_o~o73>jQR|DLjk(WjX&A{q*+jrKv+09b0<2}Y8j;*lhhMMf2bq7U~C9IBJMydAJwGTi&Wi$!Wg'
))
if len(STRONG_RAW) != 46106 or hashlib.sha256(STRONG_RAW).hexdigest() != "9f6537f6970db7c0f4a9f1e4acc50727e686a3a5bb1056f01ef53276ab5b1834":
    raise RuntimeError("complete original strong reader fixture differs")
strong = types.ModuleType("installed16_original_strong")
strong.__file__ = str(ROOT / "frozen_original_strong_reader.py")
exec(compile(STRONG_RAW, strong.__file__, "exec"), vars(strong))
SOURCE = ast.parse(raw)
original_raw = (ROOT / "hia_current_native_lifecycle.py").read_bytes()
if len(original_raw) != 64762 or hashlib.sha256(original_raw).hexdigest() != "55fe4c2ff69edaa2643e3b2e340c76d2971c63372d86ee471f081528b4f94a06":
    raise RuntimeError("the independently frozen original lifecycle changed")
ORIGINAL = ast.parse(original_raw)


class Clock:
    def __init__(self):
        self.now = 0.0
    def monotonic(self):
        return self.now
    def monotonic_ns(self):
        return int(round(self.now * 1_000_000_000))
    def sleep(self, seconds):
        self.now += seconds


def nested(name, overrides, cells=None):
    """Compile the actual nested function unchanged inside its own lexical cells."""
    main = next(n for n in SOURCE.body if isinstance(n, ast.FunctionDef) and n.name == "main")
    node = copy.deepcopy(next(n for n in main.body if isinstance(n, ast.FunctionDef) and n.name == name))
    names = sorted({name for item in ast.walk(node) if isinstance(item, ast.Nonlocal) for name in item.names})
    arguments = ", ".join(name + "=None" for name in names)
    factory = ast.parse("def _fixture(" + arguments + "):\n    pass\n").body[0]
    factory.body = [node, ast.Return(value=ast.Name(id=name, ctx=ast.Load()))]
    tree = ast.fix_missing_locations(ast.Module(body=[factory], type_ignores=[]))
    namespace = dict(vars(lifecycle))
    namespace.update(overrides)
    exec(compile(tree, str(CANDIDATE), "exec"), namespace)
    return namespace["_fixture"](**(cells or {}))


def envelope(value):
    return {"isError": False, "content": [{"type": "text", "text": json.dumps(value, separators=(",", ":"))}]}


def entry_bytes(sections):
    position = 104
    offsets, chunks = [], []
    for section in sections:
        offsets.append(position)
        chunks.append(struct.pack("<Q", len(section)) + section)
        position += 8 + len(section)
    config = b"HIAWEC01" + struct.pack("<12Q", position, *offsets) + b"".join(chunks)
    header = bytearray(256)
    header[:7] = b"\x7fELF\x02\x01\x01"
    struct.pack_into("<H", header, 18, 62)
    return bytes(header) + config + struct.pack("<Q", len(config))


def write(path, raw, mode):
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists():
        path.chmod(0o600)
    path.write_bytes(raw)
    path.chmod(mode)


def execution_fixture(root):
    installation, depot = root / "installation", root / "depot"
    package = "a" * 64
    launcher = b"\x7fELF\x02\x01\x01" + bytes(32) + b"parser-fixture-not-executable"
    capsule = b"capsule-parser-fixture-only"
    profile = b'{"schema":"fixture-only"}\n'
    full = {"schema": "hepta.hia.evaluate-full-worker.v1",
            "launcher": "store/" + package + "/hia-agent-evaluate-full-launcher",
            "launcher_sha256": lifecycle.digest(launcher), "release": "store/" + package,
            "capsule": "evaluate-full-worker-capsule.bin", "capsule_sha256": lifecycle.digest(capsule)}
    sections = [b"worker.json\0", profile, ("store/" + package).encode() + b"\0",
                (full["capsule"] + "\0" + full["capsule_sha256"] + "\0").encode(), launcher]
    sections += [b'{"identities":"parser-fixture"}\n', b"suffix\0", b"-B\0", b"--state-root\0",
                 b"manifest-pair\0", b"--installation-manifest\0"]
    entry = entry_bytes(sections)
    paths = {
        "entry": installation / "hia-agent-worker",
        "profile": installation / "worker.json",
        "full": installation / "evaluate-full-worker.json",
        "launcher": installation / full["launcher"],
        "depot_launcher": depot / "hia-agent-evaluate-full-launcher",
        "capsule": installation / full["capsule"],
    }
    for key, content, mode in (("entry", entry, 0o500), ("profile", profile, 0o400),
                               ("full", lifecycle.encoded(full) + b"\n", 0o400),
                               ("launcher", launcher, 0o500), ("depot_launcher", launcher, 0o500),
                               ("capsule", capsule, 0o400)):
        write(paths[key], content, mode)
    members = {"hia-agent-evaluate-full-launcher": {**lifecycle.pin(launcher), "mode": 0o500}}
    return {"installation": installation, "depot": depot, "package": package, "members": members,
            "entry": entry, "sections": sections, "launcher": launcher, "full": full, "paths": paths}


class Installed16Controls(unittest.TestCase):
    def test_original_component_producers_and_case_validators_are_unchanged(self):
        names = ("expected_cancel_cases", "validate_launch_report", "validate_cancel_report",
                 "isolated_component_command", "validate_cancel_ack", "validate_rpc_cancel")
        for name in names:
            with self.subTest(name=name):
                old = next(n for n in ORIGINAL.body if isinstance(n, ast.FunctionDef) and n.name == name)
                new = next(n for n in SOURCE.body if isinstance(n, ast.FunctionDef) and n.name == name)
                self.assertEqual(ast.dump(new, include_attributes=False), ast.dump(old, include_attributes=False))
        self.assertEqual(len(lifecycle.expected_cancel_cases()), 79)

    def test_exact_five_case_inventory_rejects_missing_duplicate_extra_and_changed_jobs(self):
        cases = [{"name": name, "job": {"query": {"job_id": name}}} for name in lifecycle.CASE_NAMES]
        auxiliary = {"read": {"query": {"job_id": "read"}}, "business": {"query": {"job_id": "business"}}}
        expected = {**auxiliary, **{row["name"]: row["job"] for row in cases}}
        lifecycle.validate_final_inventory(cases, auxiliary, copy.deepcopy(expected))
        for removed in range(5):
            with self.subTest(removed=removed), self.assertRaises(ValueError):
                lifecycle.validate_final_inventory(cases[:removed] + cases[removed+1:], auxiliary, expected)
        for rows, observed in ((cases + [cases[0]], expected),
                               (cases, {**expected, "unrequested": {}}),
                               (cases, {key: value for key, value in expected.items() if key != "read"}),
                               (cases, {**expected, cases[0]["name"]: {"query": {"job_id": "another"}}})):
            with self.assertRaises(ValueError):
                lifecycle.validate_final_inventory(rows, auxiliary, observed)

    def test_domain_body_refuses_duplicate_fields_extra_content_and_json_type_aliases(self):
        value = {"contract_version": lifecycle.CONTRACT, "status": "completed", "result": {"flag": False}}
        original = envelope(value)
        self.assertEqual(lifecycle.decode_domain_result(original), value)
        for changed in (
            {**original, "structuredContent": {**value, "result": {"flag": 0}}},
            {**original, "content": original["content"] * 2},
            {"content": [{"type": "text", "text": '{"contract_version":"a","contract_version":"b"}'}]},
            {"content": [{"type": "text", "text": '{"contract_version":"a","elapsed":NaN}'}]},
            {"content": [{"type": "text", "text": '{"contract_version":true}'}]},
        ):
            with self.assertRaises(ValueError):
                lifecycle.decode_domain_result(changed)
        self.assertFalse(lifecycle.exact_json({"deadline": 120}, {"deadline": 120.0}))
        self.assertFalse(lifecycle.exact_json({"enabled": False}, {"enabled": 0}))

    def test_audit_state_keeps_semantic_rejections_failed_and_unknown_uncertainty(self):
        for code in ("HIA_JOB_BINDING_NOT_FOUND", "HIA_JOB_OPERATION_MISMATCH",
                     "HIA_JOB_CONTROL_UNSUPPORTED_TRANSPORT"):
            row = {"contract_version": lifecycle.CONTRACT, "status": "rejected",
                   "error": {"code": code, "automatic_operation_retry": False}}
            self.assertEqual(lifecycle.control_audit_state(row), "failed")
            for retry in (True, 0, "false", None):
                self.assertEqual(lifecycle.control_audit_state({**row, "error": {**row["error"], "automatic_operation_retry": retry}}), "unknown")
            self.assertEqual(lifecycle.control_audit_state({**row, "contract_version": "other"}), "unknown")
        self.assertEqual(lifecycle.control_audit_state({"contract_version": lifecycle.CONTRACT, "status": "completed"}), "completed")
        self.assertEqual(lifecycle.control_audit_state({"contract_version": lifecycle.CONTRACT, "status": "unknown"}), "unknown")

    def test_control_reply_binds_exact_operation_and_explicit_observation_scope(self):
        operation = {"host": "public_native", "job_id": "job", "request_sha256": "a" * 64, "report_artifact": None}
        result = {"action": "status", "terminal_publication_confirmed": False,
                  "complete_output_bytes_read": False, "business_result_qualified": False,
                  "automatic_operation_retry": False}
        reply = {"contract_version": lifecycle.CONTRACT, "status": "completed",
                 "operation": operation, "result": result}
        lifecycle.validate_control_reply(reply, operation, "status")
        for value in (dict(reply, operation={**operation, "job_id": "other"}),
                      dict(reply, result={**result, "terminal_publication_confirmed": 0}),
                      dict(reply, result={**result, "automatic_operation_retry": 0}),
                      dict(reply, result={**result, "business_result_qualified": True}),
                      dict(reply, contract_version="other")):
            with self.assertRaises(ValueError):
                lifecycle.validate_control_reply(value, operation, "status")

    def test_original_five_second_lease_rejects_late_signal_and_late_evidence(self):
        for phase in ("signal", "evidence"):
            with self.subTest(phase=phase):
                clock = Clock()
                lease = object.__new__(lifecycle.InputLease)
                lease.acquired_ns = 0
                lease.triggered_ns = None
                def sleep(_):
                    clock.now = 5.001 if phase == "signal" else 4.999
                    lease.triggered_ns = clock.monotonic_ns()
                def evidence():
                    if phase == "evidence":
                        clock.now = 5.001
                    return {"break_monotonic_ns": lease.triggered_ns}
                lease.evidence = evidence
                with mock.patch.object(lifecycle.time, "monotonic_ns", side_effect=clock.monotonic_ns), \
                        mock.patch.object(lifecycle.time, "sleep", side_effect=sleep):
                    with self.assertRaises(ValueError):
                        lease.wait()
        clock = Clock()
        lease = object.__new__(lifecycle.InputLease)
        lease.acquired_ns, lease.triggered_ns = 0, 0
        lease.evidence = lambda: {"break_monotonic_ns": 0}
        with mock.patch.object(lifecycle.time, "monotonic_ns", side_effect=clock.monotonic_ns):
            self.assertEqual(lease.wait()["wait_deadline_monotonic_ns"], 5_000_000_000)

    def test_shared_terminal_deadline_is_not_restarted(self):
        clock = Clock()
        clock.now = 29.9
        def observe(_):
            clock.now = 30.001
            return {"terminal_publication_confirmed": True}
        with mock.patch.object(lifecycle.time, "monotonic", side_effect=clock.monotonic):
            with self.assertRaises(ValueError):
                lifecycle.wait_native_terminal({}, observe, deadline=30)

    def test_rpc_evidence_save_is_inside_same_fifteen_second_deadline(self):
        clock = Clock()
        saves = []
        def save():
            saves.append(True)
            clock.now = 15.001
        observed = {"ok": True}
        actual = nested("rpc_tool", {
            "time": clock, "config": {"state_dir": "/fixture-only"},
            "strong": types.SimpleNamespace(audit_records=lambda _: {}),
            "record_call": lambda _: None,
            "connection": types.SimpleNamespace(request=lambda *args: observed, sequence=1),
            "report": {"audit_publications": []}, "save": save,
        })
        with self.assertRaises(ValueError):
            actual("usage_stats", {}, 15)
        self.assertEqual(saves, [True])

    def test_terminal_success_cannot_skip_late_full_inventory_or_original_proof(self):
        for late in ("inventory", "proof"):
            with self.subTest(late=late):
                clock = Clock()
                operation = {"job_id": "job", "host": "public_native", "request_sha256": "a" * 64}
                row = {"accepted": {"operation": operation}, "published_jobs": {"job": {"pin": "b" * 64}}}
                result = {"action": "status", "terminal_publication_confirmed": True, "state": "cancelled",
                          "complete_output_bytes_read": False, "business_result_qualified": False,
                          "automatic_operation_retry": False}
                response = {"contract_version": lifecycle.CONTRACT, "status": "completed",
                            "operation": operation, "result": result}
                visited = []
                def proof(*_):
                    visited.append("proof")
                    if late == "proof":
                        clock.now = 31
                    return {"parser_control_only": True}
                def jobs():
                    visited.append("inventory")
                    if late == "inventory":
                        clock.now = 31
                    return row["published_jobs"]
                actual = nested("public_cancel_terminal", {
                    "time": clock, "control_call": lambda *args, **kwargs: response,
                    "strong": types.SimpleNamespace(live=lambda _: False),
                    "worker_bindings": {"job": {}}, "installed_terminal_evidence": proof, "jobs": jobs,
                })
                with self.assertRaises(ValueError):
                    actual(row, (11, 12), [0, 1])
                self.assertEqual(visited, ["proof", "inventory"])

    def test_worker_entry_config_rejects_overlap_short_footer_trailing_data_and_wrong_magic(self):
        sections = [b"section-" + str(i).encode() for i in range(11)]
        entry = entry_bytes(sections)
        _, actual = lifecycle.worker_entry_sections(entry)
        self.assertEqual(actual, sections)
        variants = [entry[:-1], entry + b"x"]
        for offset, replacement in ((256, b"WRONGMAG"), (256+16, struct.pack("<Q", 105)),
                                    (256+8, struct.pack("<Q", 1)), (len(entry)-8, struct.pack("<Q", 1<<20))):
            variants.append(entry[:offset] + replacement + entry[offset+len(replacement):])
        for value in variants:
            with self.assertRaises(ValueError):
                lifecycle.worker_entry_sections(value)

    def test_actual_regular_files_bind_entry_launcher_capsule_package_and_modes(self):
        with tempfile.TemporaryDirectory(dir=ROOT) as folder:
            fixture = execution_fixture(Path(folder))
            image, proof = lifecycle.installed_worker_execution(strong, fixture["installation"], fixture["depot"],
                fixture["package"], fixture["members"], lifecycle.digest(fixture["entry"]))
            self.assertEqual(image, fixture["launcher"])
            self.assertEqual(len(proof["files"]), 6)
            self.assertEqual(proof["entry"]["sha256"], lifecycle.digest(fixture["entry"]))
        for change in ("entry_sha", "capsule_bytes", "capsule_mode", "manifest_type", "depot_bytes", "member_mode", "symlink"):
            with self.subTest(change=change), tempfile.TemporaryDirectory(dir=ROOT) as folder:
                fixture = execution_fixture(Path(folder))
                expected = lifecycle.digest(fixture["entry"])
                if change == "entry_sha":
                    expected = "0" * 64
                elif change == "capsule_bytes":
                    write(fixture["paths"]["capsule"], b"other capsule", 0o400)
                elif change == "capsule_mode":
                    fixture["paths"]["capsule"].chmod(0o600)
                elif change == "manifest_type":
                    value = {**fixture["full"], "launcher_sha256": True}
                    write(fixture["paths"]["full"], lifecycle.encoded(value)+b"\n", 0o400)
                elif change == "depot_bytes":
                    write(fixture["paths"]["depot_launcher"], b"other image", 0o500)
                elif change == "member_mode":
                    fixture["members"]["hia-agent-evaluate-full-launcher"]["mode"] = True
                elif change == "symlink":
                    source = fixture["paths"]["capsule"]
                    other = source.with_name("other-capsule")
                    source.rename(other)
                    source.symlink_to(other.name)
                with self.assertRaises((ValueError, OSError)):
                    lifecycle.installed_worker_execution(strong, fixture["installation"], fixture["depot"],
                        fixture["package"], fixture["members"], expected)

    def test_rejected_business_result_still_requires_complete_bound_worker_report(self):
        arguments = {"catalog_sha256": "c" * 64, "budget": 1}
        request = {"schema": "hia-agent-worker-request-v1", "tool": "hia_adopt", "arguments": arguments,
                   "catalog_sha256": "c" * 64, "profile_sha256": "d" * 64}
        request["request_sha256"] = lifecycle.digest(lifecycle.encoded(request))
        profile = {key: str(n) * 64 for n, key in enumerate(("worker_sha256", "backend_sha256", "native_helpers_sha256"))}
        response = {"status": "rejected", "request_id": "r-" + "e"*64,
                    "error": {"code": "STALE", "automatic_operation_retry": False}}
        report = {"schema": "hia-agent-worker-report-v1", "complete": True, "response": response, **profile,
                  **{key: request[key] for key in ("tool", "request_sha256", "profile_sha256", "catalog_sha256")}}
        lifecycle.validate_worker_completion(report, request, response, profile)
        for value in (dict(report, complete=False), dict(report, request_sha256="f"*64),
                      dict(report, response={**response, "error": {"code": "STALE", "automatic_operation_retry": 0}})):
            with self.assertRaises(ValueError):
                lifecycle.validate_worker_completion(value, request, response, profile)

    @unittest.skipUnless(sys.platform == "linux", "requires actual Linux leases")
    def test_actual_kernel_lease_blocks_private_reader_until_release(self):
        with tempfile.TemporaryDirectory(dir=ROOT) as folder:
            path = Path(folder) / "input"
            raw = b"owned reader; no native Worker qualification\n"
            write(path, raw, 0o600)
            child = None
            old_handler = signal.getsignal(signal.SIGIO)
            try:
                with lifecycle.InputLease(path) as lease:
                    child = subprocess.Popen([sys.executable, "-I", "-B", "-c",
                        "import pathlib,sys;sys.stdout.buffer.write(pathlib.Path(sys.argv[1]).read_bytes())", str(path)],
                        stdout=subprocess.PIPE, stderr=subprocess.PIPE)
                    proof = lease.wait()
                    self.assertLess(proof["break_monotonic_ns"], proof["wait_deadline_monotonic_ns"])
                    self.assertIsNone(child.poll())
                    self.assertFalse(select.select([child.stdout], [], [], 0)[0])
                    lease.close()
                    output, errors = child.communicate(timeout=5)
                    self.assertEqual((child.returncode, output, errors), (0, raw, b""))
                self.assertEqual(signal.getsignal(signal.SIGIO), old_handler)
            finally:
                if child is not None and child.poll() is None:
                    child.kill()
                    child.wait(timeout=5)

    @unittest.skipUnless(sys.platform == "linux", "requires actual Linux pidfds")
    def test_actual_full_input_pipe_cannot_block_past_shared_request_deadline(self):
        script = """import json,pathlib,sys,time
first=json.loads(sys.stdin.readline())
pathlib.Path(sys.argv[1]).write_text('stopped-reading')
print(json.dumps({'jsonrpc':'2.0','id':first['id'],'result':{}}),flush=True)
time.sleep(60)
"""
        before = set(Path("/proc/self/fd").iterdir())
        with tempfile.TemporaryDirectory(dir=ROOT) as folder:
            root = Path(folder)
            connection = lifecycle.Wire([sys.executable, "-I", "-B", "-c", script, str(root/"ready")],
                root, 1, {"PATH": "", "LANG": "C"}, root)
            try:
                self.assertTrue((root / "ready").is_file())
                start = time.monotonic()
                with self.assertRaisesRegex(ValueError, "send deadline"):
                    connection.request("tools/call", {"name": "fixture", "arguments": {"data": "x" * (1<<20)}}, timeout=0.5)
                self.assertLess(time.monotonic() - start, 2)
                actual_input = (root / "session-1/stdin").read_bytes()
                self.assertGreater(len(actual_input), 0)
                self.assertLess(len(actual_input), 1<<20)
                connection.crash()
                receipt = connection.close()
                self.assertEqual(receipt["exit_code"], -signal.SIGKILL)
                self.assertEqual(receipt["cleanup_errors"], [])
                self.assertEqual(receipt["files"]["stdin"], lifecycle.pin(actual_input))
            finally:
                if not connection.closed:
                    if connection.process.poll() is None:
                        connection.crash()
                    connection.close()
        self.assertEqual(set(Path("/proc/self/fd").iterdir()), before)

    def test_buffered_response_is_refused_after_deadline_and_after_late_capture(self):
        message = lifecycle.encoded({"jsonrpc": "2.0", "id": "one", "result": {}}) + b"\n"
        for late in ("before", "event"):
            with self.subTest(late=late):
                clock = Clock()
                clock.now = 15.001 if late == "before" else 0
                wire = object.__new__(lifecycle.Wire)
                wire.pending = bytearray(message)
                wire.event = lambda *_: setattr(clock, "now", 15.001)
                with mock.patch.object(lifecycle.time, "monotonic", side_effect=clock.monotonic):
                    with self.assertRaises(ValueError):
                        wire.receive(15)


class Installed16ParentAndDeadlineControls(unittest.TestCase):
    def test_parent_requires_actual_mode8_and_exact_default_selection_scope(self):
        runtime, hepta = "a" * 40, "b" * 40
        value = {
            "schema": "hepta.runtime.current-native-installed-consumer.v1", "status": "PASS",
            "sources": {"runtime": {"commit": runtime}, "hepta": {"commit": hepta}},
            "checks": dict.fromkeys(lifecycle.PARENT_CHECKS, True), "cleanup_errors": [],
            "claims": {"production_activated": False, "general_runtime_136_handlers_replaced": False},
            "original_native_jobs": {"one": {"observed": {"terminal_publication_confirmed": True}}},
            "worker_install_result_profile": "native-mode8-v1",
            "current_install_result_files": {str(n): {} for n in range(10)},
            "worker_install_receipt": {str(n): "parser-fixture" for n in range(21)},
            "current_installed_profile_selection": {
                "schema": "hepta.hia.job-control-installed-selection.v1", "contract": lifecycle.CONTRACT,
                "source_head": hepta, "selected_worker_protocol": "03",
                "selected_installed_entry": "hia-mcp-service", "private_controller_state_selected": False,
            },
        }
        self.assertIs(lifecycle.validate_parent(value, runtime, hepta), value)
        changes = [
            ("worker_install_result_profile", None),
            ("worker_install_result_profile", "legacy-wrapper-v1"),
            ("worker_install_result_profile", True),
            ("current_install_result_files", {str(n): {} for n in range(9)}),
            ("worker_install_receipt", {str(n): {} for n in range(20)}),
            ("current_installed_profile_selection", None),
        ]
        for key, replacement in changes:
            with self.subTest(field=key, replacement=replacement), self.assertRaises(ValueError):
                lifecycle.validate_parent({**value, key: replacement}, runtime, hepta)
        selected = value["current_installed_profile_selection"]
        for key, replacement in (
            ("schema", "other"), ("contract", "other"), ("source_head", "c" * 40),
            ("selected_worker_protocol", "02"), ("selected_worker_protocol", 3),
            ("selected_installed_entry", "hia-mcp-service-legacy14"),
            ("private_controller_state_selected", 0), ("private_controller_state_selected", True),
        ):
            with self.subTest(field=key, replacement=replacement), self.assertRaises(ValueError):
                lifecycle.validate_parent({**value,
                    "current_installed_profile_selection": {**selected, key: replacement}}, runtime, hepta)

    def test_actual_main_compares_complete_parent_selection_before_private_config(self):
        main = next(n for n in SOURCE.body if isinstance(n, ast.FunctionDef) and n.name == "main")
        body = next(n.body for n in main.body if isinstance(n, ast.Try))
        index = next(i for i, n in enumerate(body) if isinstance(n, ast.Assign)
                     and len(n.targets) == 1 and isinstance(n.targets[0], ast.Name)
                     and n.targets[0].id == "parent_selection")
        original = {"source_files": {"first": {"sha256": "a" * 64}},
                    "worker_entry": {"bytes": 128, "sha256": "b" * 64},
                    "runtime_config": {"path": "/original/runtime-config.json", "sha256": "c" * 64},
                    "private_controller_state_selected": False}
        variants = [copy.deepcopy(original)]
        for field, replacement in (
            ("source_files", {}), ("worker_entry", {"bytes": 128.0, "sha256": "b" * 64}),
            ("runtime_config", {"path": "/private/runtime-config.json", "sha256": "c" * 64}),
            ("private_controller_state_selected", 0),
        ):
            variants.append({**original, field: replacement})
        variants.append({**original, "extra": False})
        calls = []
        for n, actual in enumerate(variants):
            namespace = dict(vars(lifecycle))
            namespace.update(parent={"current_installed_profile_selection": original}, report={},
                original_config_path=Path("/original/runtime-config.json"),
                selected_installed_profile=lambda path: (calls.append(path) or actual))
            code = compile(ast.Module(body=body[index:index+3], type_ignores=[]), str(CANDIDATE), "exec")
            if n == 0:
                exec(code, namespace)
                self.assertEqual(namespace["report"]["parent_installed_default_selection"], original)
            else:
                with self.assertRaises(ValueError):
                    exec(code, namespace)
                self.assertEqual(namespace["report"], {})
        self.assertEqual(calls, [Path("/original/runtime-config.json")] * len(variants))

    def test_selector_uses_each_explicit_config_with_same_original_installation_pins(self):
        with tempfile.TemporaryDirectory(dir=ROOT) as folder:
            directory = Path(folder)
            original, private = directory / "original.json", directory / "private.json"
            original.write_bytes(b'{"state_dir":"/original","enabled":true}\n')
            private.write_bytes(b'{"state_dir":"/private","enabled":true}\n')
            calls = []
            selected = {"members": {"profile.json": {"sha256": "p" * 64}}, "package_sha256": "q" * 64}
            binding = {"runtime_config_sha256": lifecycle.digest(original.read_bytes()),
                       "controller_manifest_sha256": "m" * 64, "worker_entry_sha256": "e" * 64}
            actual = nested("selected_installed_profile", {
                "profile_reader": types.SimpleNamespace(PROFILE="profile.json",
                    bind_installed_profile=lambda **kw: (calls.append(kw) or kw)),
                "depot": directory / "depot", "source": directory / "source",
                "installation": directory / "installation", "selected": selected, "binding": binding,
                "args": types.SimpleNamespace(expected_hepta_source="h" * 40),
                "report": {"sources": {"hepta": {"tree": "t" * 40}},
                           "actual_install_stdout": {"sha256": "r" * 64}},
                "manifest_path": directory / "controller.json", "parent_path": directory / "parent.json",
            })
            for path in (original, private):
                result = actual(path)
                self.assertEqual(result["runtime_config"], path)
                self.assertEqual(result["expected_config_sha256"], lifecycle.digest(path.read_bytes()))
                self.assertEqual(result["expected_installed_config_sha256"], binding["runtime_config_sha256"])
                self.assertEqual(result["expected_worker_entry_sha256"], binding["worker_entry_sha256"])
                self.assertEqual(result["worker_install_receipt"], directory / "native-worker-install.stdout")
            self.assertEqual({k: v for k, v in calls[0].items()
                              if k not in ("runtime_config", "expected_config_sha256")},
                             {k: v for k, v in calls[1].items()
                              if k not in ("runtime_config", "expected_config_sha256")})

    def test_original_180_second_counterexamples_share_full_completion_deadline(self):
        # These are the independently observed V1 witnesses, now kept as
        # regression controls. They run the candidate AST, not a model of it.
        for phase in ("timely", "initial-inventory", "poll-inventory", "worker-proof", "final-inventory"):
            with self.subTest(phase=phase):
                clock = Clock()
                published = {"original-job": {"pin": "unchanged"}}
                row = {"accepted": {"status": "accepted", "contract_version": "v1"},
                       "arguments": {}, "job": {}, "published_jobs": published}
                calls, deadlines = [], []
                def jobs():
                    calls.append("jobs")
                    count = calls.count("jobs")
                    if ((phase == "initial-inventory" and count == 1)
                            or (phase == "poll-inventory" and count == 2)
                            or (phase == "final-inventory" and count == 3)):
                        clock.now = 180.1
                    return published
                def domain(*_):
                    clock.now = 0.01
                    return {"status": "completed", "contract_version": "v1"}
                def readback(*_, deadline):
                    deadlines.append(deadline)
                    self.assertEqual(deadline, 180.0)
                    if phase == "worker-proof":
                        clock.now = 180.1
                    return {"original": "bound"}
                class ToolClient:
                    def __init__(self, callback, **kwargs):
                        self.callback = callback
                    def call(self, name, args):
                        return self.callback(name, args)
                actual = nested("complete_published", {"time": clock, "jobs": jobs,
                    "domain_call": domain, "completed_worker_readback": readback,
                    "ToolClient": ToolClient, "source": Path("/fixture-only"), "record_call": lambda _: None})
                if phase == "timely":
                    self.assertEqual(actual(row, published),
                        ({"status": "completed", "contract_version": "v1"}, {"original": "bound"}))
                    self.assertEqual(deadlines, [180.0])
                else:
                    with self.assertRaises(ValueError):
                        actual(row, published)
                    self.assertEqual(clock.now, 180.1)

    def test_native_control_subread_cannot_restart_the_parent_deadline(self):
        for late in (False, True):
            with self.subTest(late=late), tempfile.TemporaryDirectory(dir=ROOT) as folder:
                clock = Clock()
                clock.now = 10
                directory = Path(folder)
                image = b"actual-function parser-control image"
                query, received = {"job_id": "original"}, []
                def ordinary(path, bound):
                    return image if path.name == "hia-job-observation" else b'{"job_id":"original"}'
                def capture(*args, **kwargs):
                    received.append(kwargs["timeout"])
                    clock.now = 11.001 if late else 10.5
                    return {"stderr": {"bytes": 0}}
                actual = nested("native_control", {"time": clock, "controller": directory,
                    "public": types.SimpleNamespace(ordinary=ordinary),
                    "binding": {"roles": {"hia-job-observation": lifecycle.pin(image)}},
                    "consumer": types.SimpleNamespace(observation_frame=lambda _: b"original-frame", capture_owned=capture),
                    "output": directory, "private": directory, "report": {"commands": []}, "save": lambda: None,
                }, {"control_number": 0})
                if late:
                    with self.assertRaises(ValueError):
                        actual(query, deadline=11)
                else:
                    self.assertEqual(actual(query, deadline=11), {"job_id": "original"})
                self.assertEqual(received, [1])

    def test_metadata_decode_remains_inside_the_original_fifteen_seconds(self):
        for late in (False, True):
            with self.subTest(late=late):
                clock = Clock()
                def decode(raw):
                    clock.now = 15.001 if late else 0.01
                    return json.loads(raw)
                actual = nested("metadata_call", {"time": clock,
                    "rpc_tool": lambda *args: envelope({"original": True}), "strict_json": decode})
                if late:
                    with self.assertRaises(ValueError):
                        actual("usage_stats", {})
                else:
                    self.assertEqual(actual("usage_stats", {}), {"original": True})


if __name__ == "__main__":
    unittest.main(verbosity=2)
