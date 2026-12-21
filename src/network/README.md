# src/network — 连山语言版 network 模块

用**连山开发语言**（`.ls`）重写的 network 模块，对接现有生态（`ls_platform` 的 `ls_plat_*`），
**不用旧 QHT 基础库**（`qht_*` 那一套已搁置）。

参考设计：`/Users/zihua/Desktop/LianShan_Toolchain/network/`（旧 C 实现，仅作功能参考）。

## 文件清单

| 文件 | 内容 | 状态 |
|---|---|---|
| `ls_net_sha256.ls` | SHA-256 + HMAC-SHA256 | ✅ 验证通过 |
| `ls_net_aes.ls` | AES-128 块加密/解密（FIPS-197） | ✅ 验证通过 |
| `ls_net_prf.ls` | TLS 1.2 PRF（RFC 5246 标准，非旧版假 PRF） | ✅ 验证通过 |
| `ls_net_url.ls` | URL 解析（host/port/path/is_https） | ✅ 验证通过 |

**未做**（生态缺 socket / DNS，见 `docs/network生态缺失报告.md`）：
HTTP 客户端、TCP、TLS 握手、DNS。

## 使用方式

```ls
import ls_net_sha256;
import ls_net_aes;
import ls_net_prf;
import ls_net_url;

// 编译（module-dir 里要有 ls_platform.ls 等被 import 的 .ls）
//   main_ls_bin4 xxx.ls --module-dir /tmp -S -o xxx.s
// 汇编/链接（示例，手工链）
//   clang -c xxx.s -o xxx.o
//   clang -nostartfiles -Wl,-e,_start -Wl,-stack_size,0x1000000 \
//     -Wl,-ld_classic -Wl,-arch,x86_64 -Wl,-platform_version,macos,13.0,13.0 \
//     xxx.o start_host.o libls_platform.a libls_baselib.a -o xxx
```

## 各模块接口（函数签名，双份形参风格）

### ls_net_sha256.ls
```ls
open ls_bit64 ls_sha_init:(ls_bit64)ctx;                                   // ctx 至少 384 字节
open ls_bit64 ls_sha_update:(ls_bit64)ctx, data:(ls_bit64)data, len:(ls_bit64)len;
open ls_bit64 ls_sha_final:(ls_bit64)ctx, out:(ls_bit64)out;               // out 32 字节
open ls_bit64 ls_sha256_with_ctx:(ls_bit64)data, len:(ls_bit64)len, out:(ls_bit64)out, ctx:(ls_bit64)ctx;
open ls_bit64 ls_hmac_sha256:(ls_bit64)key, klen:(ls_bit64)klen, data:(ls_bit64)data,
                          dlen:(ls_bit64)dlen, out:(ls_bit64)out, ctx:(ls_bit64)ctx;  // ctx 至少 1024 字节
```

**ctx 布局**（`ls_sha_*` 自己用）：
- ctx+0..32：8 个 u32 状态（用 `ls_plat_storeu32` 存）
- ctx+32..40：bitcount u64
- ctx+40..104：64 字节 buffer
- ctx+112..364：transform 的 w[0..63] 临时区（128 字节）
- **ctx 需 ≥ 512 字节**（推荐用 `ls_alloc:1024`）

### ls_net_aes.ls
```ls
open ls_bit64 ls_aes_sbox_expand:(ls_bit64)tbl;    // tbl = 1024+ 字节
open ls_bit64 ls_aes_rsbox_expand:(ls_bit64)tbl;   // 同上（rsbox 写 tbl+256..511）
open ls_bit64 ls_aes_expand_key:(ls_bit64)ctx, key:(ls_bit64)key;   // ctx 176 字节（44 u32）
open ls_bit64 ls_aes_encrypt_block:(ctx, inp, outp, tbl);          // 16 字节块
open ls_bit64 ls_aes_decrypt_block:(ctx, inp, outp, tbl);
```
- `tbl` 布局：0..255 sbox，256..511 rsbox，512..527 state 临时区
- 无 CBC（旧 C 也没有）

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
`out` 布局：
| 偏移 | 内容 |
|---|---|
| 0 | port (u32，大端) |
| 8 | is_https (0/1) |
| 16 | host_len |
| 24 | path_len |
| 32 | host[128]（\0 结尾） |
| 160 | path[256]（\0 结尾） |

（注意：`ls_plat_loadu32/storeu32` 是**大端**字节序！）

## 验证记录（2026-12-21）

| 用例 | 结果 |
|---|---|
| sha256("abc") | `ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad` ✓ = python hashlib |
| hmac_sha256(key="key", "The quick brown fox…") | `f7bc83f4…` ✓ （python hmac 一致）|
| hmac klen=100 (>64 分支) | ✓ |
| AES-128 FIPS-197 向量 | ct=`69c4e0d86a7b0430d8cdb78070b4c55a`, decrypt 回 pt ✓ |
| TLS1.2 PRF(RFC5246) 100 字节 | ✓ |
| URL `https://example.com:8080/api/v1?x=1` | host=example.com, port=8080, https=1, path="/api/v1"(len 7) ✓ |
