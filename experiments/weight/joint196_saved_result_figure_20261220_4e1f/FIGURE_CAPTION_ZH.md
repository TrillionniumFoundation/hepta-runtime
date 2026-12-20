# Joint196：保存结果的科学对比图

**图A。** 新模拟世界中，reference、R3 与 LP 相对 parent 的 root 均值差在每个端点精确相同。IID/learned为 −0.0483204865932401，IID/independent为 −0.044610664113645046；OOD/learned为 +0.00423688099842023，OOD/independent为 +0.005540177571701854。每个端点均为8个world。两个law使用相同world，不能把两law当作额外独立样本。图中显示的是模拟utility，不是百分比收益或实盘利润。

**图B。** 每个点代表一个world，按保存顺序排列，没有随机jitter。只展示learned-law的LP−R3 root差：33个已曝光设计world中，32个精确为0，1个为900719925474099/72057594037927936，约+0.0125；16个新模拟world（8 IID、8 OOD）全部精确为0。新IID用圆点、新OOD用方点。旧33个world已参与候选设计，不能视作新的泛化证据。

旧LP replay记录使用字段vs_reference。另行读取原R3已保存的33个world summary，逐world/两law确认R3相对reference的root、最小/最大state差均为0、全部state未变且动作相同，因此这个固定域上的LP−reference严格等于LP−R3。vs_v1是另一个baseline，图中没有使用。

**状态级限定。** 相对R3，LP在新OOD的3027个state中每种law仅改善2个，另外3025个不变；新IID的3170个state全部不变；两law都没有下降state。这些state计数不增加world样本量，也没有带来任何新world的root改善。

输入包括已完成的原评价、原后处理、旧LP replay、旧R3 summary以及两份COMPLETE supervisor回执；全部按完整字节SHA绑定。绘图只解析已保存的精确Fraction并进行格式转换，没有重新运行模型、Actor、DP、优化器或随机采样，没有绘制CI或做显著性检验。该图不主张Trader未来数据效果或生产准入。
