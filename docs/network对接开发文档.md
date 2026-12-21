# network 模块 开发文档（连山版）

> 目标目录：`/Users/zihua/Desktop/LianShan_Toolchain/src/network/`
> 参考旧代码：`/Users/zihua/Desktop/LianShan_Toolchain/network/*.c|*.h`（旧连山基础库时代产物，**搁置**，只当功能参考）

---

## 0. 定位

连山生态是**特殊生态**，非传统计算机架构 —— 工具集**只实施基础的、必要的功能**，
不完整复制现有计算机生态工具。

→ **network 模块只做「纯算法 + 纯字符串」这一类**：不依赖系统调用、可形式化、跨架构一致。
→ **不做**网络驱动层（socket/DNS/TCP/HTTP 客户端/TLS 握手）。
   旧 `network/` 里的 socket / dns / tls 部分是传统网络栈的复制，**不移植**。

---

## 1. 已交付（连山版，验证通过）

| 文件 | 内容 | 验证 |
|---|---|---|
| `ls_net_sha256.ls` | SHA-256 + HMAC-SHA256 | sha256("abc") = `ba7816bf…f20015ad`，与 Python hashlib 一致；HMAC 两例一致 |
| `ls_net_aes.ls` | AES-128 块加密/解密（ECB） | FIPS-197 向量 ct = `69c4…c55a`，decrypt 回原文 ✓ |
| `ls_net_prf.ls` | TLS 1.2 PRF（RFC 5246 标准，旧 QHTPRF.c 是假的） | 与 Python 100 字节一致 |
| `ls_net_url.ls` | URL 解析（host / port / path / is_https） | `https://example.com:8080/api/v1?x=1` → host=example.com, port=8080, https=1, path=/api/v1 ✓ |
| `README.md` | 接口说明 + 验证记录 | — |

---

## 2. 接口速查

### ls_net_sha256.ls
```ls
open ls_bit64 ls_sha_init:(ls_bit64)ctx;                       // ctx ≥ 512 字节（推荐 ls_alloc:1024）
open ls_bit64 ls_sha_update:(ls_bit64)ctx, data:(ls_bit64)data, len:(ls_bit64)len;
open ls_bit64 ls_sha_final:(ls_bit64)ctx, out:(ls_bit64)out;   // out 32 字节
open ls_bit64 ls_sha256_with_ctx:(ls_bit64)data, len:(ls_bit64)len, out:(ls_bit64)out, ctx:(ls_bit64)ctx;
open ls_bit64 ls_hmac_sha256:(ls_bit64)key, klen:(ls_bit64)klen, data:(ls_bit64)data,
                          dlen:(ls_bit64)dlen, out:(ls_bit64)out, ctx:(ls_bit64)ctx;   // ctx ≥ 1024
```
ctx 布局：state@0..32 / bitcount@32..40 / buffer@40..104 / transform w 区@112..364。

### ls_net_aes.ls
```ls
open ls_bit64 ls_aes_sbox_expand:(ls_bit64)tbl;    // tbl ≥ 1024（sbox 0..255, rsbox 256..511, state 512..528）
open ls_bit64 ls_aes_rsbox_expand:(ls_bit64)tbl;
open ls_bit64 ls_aes_expand_key:(ls_bit64)ctx, key:(ls_bit64)key;   // ctx 176 字节
open ls_bit64 ls_aes_encrypt_block:(ctx, inp, outp, tbl);
open ls_bit64 ls_aes_decrypt_block:(ctx, inp, outp, tbl);
```
无 CBC（旧 C 也没有）。

### ls_net_prf.ls
```ls
open ls_bit64 ls_prf:(ls_bit64)out, olen:(ls_bit64)olen, secret:(ls_bit64)secret, slen:(ls_bit64)slen,
                    label:(ls_bit64)label, llen:(ls_bit64)llen, seed:(ls_bit64)seed, sdlen:(ls_bit64)sdlen,
                    work:(ls_bit64)work;     // work ≥ 1024 字节
```

### ls_net_url.ls
```ls
open ls_bit64 ls_url_parse:(ls_bit64)url, n:(ls_bit64)n, out:(ls_bit64)out;   // out ≥ 512 字节
```
out 布局：port@0 / is_https@8 / host_len@16 / path_len@24 / host@32[128] / path@160[256]
（`ls_plat_loadu32/storeu32` 是**大端**）

---

## 3. 编译 / 链接 / 运行

```bash
# 1) 编译（module-dir 里要有 ls_platform.ls 等被 import 的 .ls）
main_ls_bin4 xxx.ls --module-dir /tmp -S -o xxx.s
# 2) 汇编
clang -c xxx.s -o xxx.o
# 3) 链接（无 libc，需 start_host.o）
clang -nostartfiles -Wl,-e,_start -Wl,-stack_size,0x1000000 -Wl,-ld_classic \
  -Wl,-arch,x86_64 -Wl,-platform_version,macos,13.0,13.0 \
  xxx.o start_host.o libls_platform.a libls_baselib.a -o xxx
```

- `.ls` 里 `main` 必须写 `open`（否则入口符号找不到）
- 测试程序必须 `ls_arena_init()`
- 修改 `.ls` 后先 `rm -f xxx.s` 再重编

---

## 4. 写作必守（连山语言铁律）

1. **没有 `for`** → `loop (init; cond; step; ;) { }`，`}` 后加 `;`
2. **没有 `if`** → `or (cond) { };`；互斥 `of (cond) {} of(1) {};`；链以 `;` 结尾
3. **注释只能 `//`**
4. **函数参数 ≤ 11 个**
5. **测试程序必须 `ls_arena_init()`**
6. **没有字节指针** → 全走 `ls_plat_load1/store1`
7. **形参只读**，要改传指针
8. **字符串字面量不保证 \0 结尾** → 传长度
9. **`open const` 跨模块不可见** → 门面重声明
10. **`>>` 是算术右移**，逻辑右移要掩码
11. **大常量写十六进制**
12. **`ls_bit64` 无符号** → 判负 `!= 0-1`；循环别用 `i >= 0`
13. **同函数内变量名只能声明一次**（重复声明 → 「构建 IR 失败」）
14. **实参不能是函数调用** → 先存变量
15. **`v:(... ) & M` 要加外括号** → `v:((...) & M)`
16. **`(ls_bit64)常量` 这种 cast 不允许** → 先赋变量

---

*文档生成时间：2026-12-21 11:15（GMT+8）*
