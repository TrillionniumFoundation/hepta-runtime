# 固定分支的小半径排除：纯数学补充

日期：2026-12-21。性质：对既有精确结果的事后符号推导，不是新的数值实验。原事件协议和 COMPLETE/UNDECIDED 原结果不变。本补充不计算阈值的有理数数值或近似值，不重新读取约束行、模型或运行LP。

## 使用的已保存事实

唯一残差盒事件的完整RESULT SHA256为 f1ba09f18620b38c73937b1f42c69d83a692c310bdbc5b17cf9f56f2d41c3168。原gzip证明字节SHA256为 08edc7c2fb33a902b975baddef14303e40e86ff5222cda57b8c54ae4f784ed3f。

沿用该证明中的物理Q中心c、完整仿射残差R(Q)、完整常数C，以及106条匹配行的正权重比例和Λ。设

\[
M=R(c)+C,\qquad N=\lVert r\rVert_1,\qquad \gamma=2^{-20}.
\]

原保存有理数给出M<0、N>0、Λ>0；69项保存的strict匹配有正权重。原半径1/8的保存表达式满足

\[
M+\tfrac18N-\gamma\Lambda>0.
\]

这些是此前已执行、已保存的精确符号事实；本补充没有重新计算它们。

## 原first-index分支

原完整支持恒等式是

\[
0=R(Q)+C+\sum_{i\in I}y_i\lambda_i s_i(Q).
\]

其中y_iλ_i>0。固定分支要求每个s_i≤0，且保存的strict匹配中至少一个s_i<0。因此该分支的候选必须满足R(Q)+C>0。

对同中心闭盒B_h={Q: \lVert Q-c\rVert_\infty\le h}，精确支持函数为

\[
\max_{Q\in B_h}[R(Q)+C]=M+hN.
\]

令

\[
h_{\rm fixed}=-M/N.
\]

只要0≤h≤h_fixed，盒内最大值≤0，与必要的严格正值矛盾。因此该同一固定first-index分支在B_h中被排除。h=h_fixed时也排除；此端点依赖真实strict正贡献，不能把它丢掉。

换言之，在原问题范围内，满足这个固定分支的参数必须有 \lVert Q-c\rVert_\infty>h_fixed。

## 统一正余量分支

对于更强的统一余量条件s_i≤−γ，完整恒等式只蕴含

\[
R(Q)+C\ge\gamma\Lambda.
\]

令

\[
h_\gamma=(\gamma\Lambda-M)/N.
\]

当0≤h<h_gamma时，盒内最大值M+hN<γΛ，故该统一余量分支被排除。h=h_gamma只给必要条件的等号，不能由本证据继续排除。不得把这里的小于号换成小于等于。

在同一范围内，统一gamma分支的可行参数必须有 \lVert Q-c\rVert_\infty\ge h_gamma。

## 阈值次序

无需数值求商即可得到：

\[
h_{\rm fixed}>0,\qquad
h_\gamma-h_{\rm fixed}=\gamma\Lambda/N>0.
\]

原保存的M+(1/8)N−γΛ>0又给出h_gamma<1/8。因此

\[
0<h_{\rm fixed}<h_\gamma<\tfrac18.
\]

这只说明原±1/8盒内部有一个可被该证据排除的小邻域。原完整±1/8盒仍为UNDECIDED，结论未改变。

## 不应扩大的结论

这些阈值是由这一固定仿射残差给出的必要改动下界，或充分排除邻域；不是最大不可行半径。超过阈值不表示可行，不表示更好的NDU或泛化，也不证明任何新权重产物通过质量门。

证明只属于原固定见证、目标、路径、上游和理想saved-H参数语义。它不排除允许替换安全见证的全部S_B、根值安全族或实际F64/HIA策略。gamma阈值也没有被改写为旧保存点gamma/2的阈值。

本补充新增实际约束扫描、数值阈值计算、优化器、模型、Actor、DP、候选与RNG调用均为0。
