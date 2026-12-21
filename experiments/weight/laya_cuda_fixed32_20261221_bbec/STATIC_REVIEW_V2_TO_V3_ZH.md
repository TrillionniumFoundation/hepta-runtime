# prepared_v2 静态失败路径及 v3 修复

v2 program body SHA bfede7226ee732e928c862051edcc296d87944d154d2bfb8538d05f86b254ed9。未运行v2科学事件；root确认仅PLANNED。v2所有冻结产物保留。

1. 原207–208行把运行时torch.__version__与distribution.version强制相等，API字段可具有不同CUDA local suffix。v3用相同metadata API前后比较，并保留严格module origin；运行时版本独立记录。
2. 原150–174/400行在driver中阻塞HF下载，socket timeout不能表达总DNS/redirect/download deadline。v3新增stdlib-only下载子进程，复用child_stage总deadline/termination；每chunk写入prefix字节/hash进度，文件及进程finally保留receipt，driver另记录进程结束后的实际文件大小。

两修复不涉及token/label、model loader/weights、norm gate、66次计划、F32数值设置或metrics。纯输入资格重新通过；未安装依赖、未import Torch、未执行模型或云端。该记录不把任何真实执行失败伪称为synthetic通过。
