# network 模块：生态缺失报告

> 2026-12-21 爸爸指示：「开始动工。先把能做的都做了。连山生态如果缺什么功能，就写缺失 md 报告。放到 docs 中。」
> 同日指示：**连山生态是特殊生态，非传统计算机的架构 —— 工具集只实施基础的、必要的功能，不是完整复制现有计算机生态工具。**
> 本文档只记录动工过程中**实际遇到**的生态缺口。

---

## 0. 一览

| 编号 | 缺什么 | 归属 | 状态 |
|---|---|---|---|
| M-1 | `ls_plat_loadu64 / storeu64` 不存在 | 平台层 | ✅ 已绕过（用 loadu32） |
| M-2 | `ls_plat_loadu32/storeu32` 是大端 | 平台层 | 备注（不是缺） |
| M-3 | `ls_str_to_int` | 基础库 | ✅ 已绕过（手写） |
| M-4 | 格式化到缓冲（snprintf 类） | 基础库 | ✅ 已绕过（手拼） |
| M-5 | 语言/语法坑（§7） | 语言 | 备注 |

> **不做**（按「只实施基础、必要功能」）：socket 族、DNS、poll、随机数、errno 常量、htons ——
> 这些是「传统计算机生态工具」的复制，现阶段不做。

---

## M-1 ✅ `ls_plat_loadu64 / storeu64` 不存在（已绕过）

**实际踩到的坑**：写 `ls_net_url.ls` 时用了 `ls_plat_load64` / `ls_plat_store64` → 链接报：
```
ld: Undefined symbols: _ls_plat_load64
```
查了 `LianShan_Platform/src/ls_platform.ls`（14509 字节）：
- 有 `ls_plat_load1 / store1`
- 有 `ls_plat_loadu8 / u16 / u32` 和 `ls_plat_storeu8 / u16 / u32`
- **没有** `ls_plat_loadu64 / load64 / storeu64 / store64`

**绕过**：把 64 位量改成 `ls_plat_loadu32` / `storeu32`（值都 < 2^32，够用）。

---

## M-2 `ls_plat_loadu32 / storeu32` 是大端

实测：`ls_plat_loadu32` 把 `p+0` 当作最高字节（大端），`ls_plat_storeu32` 同样。
写协议解析时不要当小端。

---

## M-3 ✅ `ls_str_to_int`（基础库缺，已绕过）

旧代码有 `qht_str_to_int(s, 10)`，新生态（`LianShan_BaseLibrary/src/ls_string.ls`）**没有**同名的。
目前 `ls_net_url.ls` 自己手写了 digit 累加。

---

## M-4 ✅ 格式化到缓冲（基础库缺，已绕过）

没有 `ls_snprintf`。`ls_plat_u64_to_dec` 之类有（u64 → 十进制字符串）。
手拼也不卡。

---

## §7 语言/编译器层的坑（动工中实际撞到的）

这些不是「功能缺失」，但消耗了时间，记下来给后面的人：

1. **`v:` 参数里带 `&` 的表达式要加外括号**：`v:(v0 + a) & M32` 被解析成 `(v:(v0+a)) & M32`；
   正确写法 `v:((v0 + a) & M32)`。
2. **实参不能是函数调用**：`ls_plat_store1:x, v:ls_plat_load1:y;` 报「未定义函数」。先存变量。
3. **`(ls_bit64)8` 这类 cast 常量不允许**（「禁止给没有运算的变量加 ()」）。先把常量赋给变量再传。
4. **同函数内变量名只能声明一次**（重复 `ls_bit64 i = 0;` → 「构建 IR 失败」）。
   所有循环变量要在函数开头声明一次，循环里用赋值。
5. **`ls_bit64` 是无符号**：`loop(; i >= 0 ;;)` 是死循环。
6. **`or` 嵌套** 3 层以上可编译可跑，但可读性差。
7. **手写 .s 探针调平台库会崩**：走完整 `main_ls_bin4 → LSA/clang → 链接` 链路即可。

---

## §8 本轮已补齐（连山版重写，验证通过）

| 文件 | 说明 | 验证 |
|---|---|---|
| `src/network/ls_net_sha256.ls` | SHA-256 + HMAC-SHA256 | sha256("abc")=ba7816bf…f20015ad（与 Python hashlib 一致）; HMAC 两例一致 |
| `src/network/ls_net_aes.ls` | AES-128 加密/解密块（ECB） | FIPS-197 标准向量：ct=69c4…c55a；decrypt 回 pt |
| `src/network/ls_net_prf.ls` | TLS 1.2 PRF（HMAC-SHA256）| RFC 5246 PRF 例子，100 字节一致 |
| `src/network/ls_net_url.ls` | URL 解析（host/port/path/is_https）| https://example.com:8080/api/v1?x=1 → host=example.com port=8080 https=1 path=/api/v1 |

---

*文档生成时间：2026-12-21 11:20（GMT+8）*
