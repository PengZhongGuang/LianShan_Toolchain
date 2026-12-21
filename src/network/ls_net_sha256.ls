// ls_net_sha256.ls
// 连山版 SHA-256（从 QHTSha256.c 语义重写，对接现有生态：只用 ls_plat_*）
//
// 上下文布局（arena 上 112 字节）：
//   +0    uint32 state[8]   （8 字，32 字节）
//   +32   uint64 bitcount
//   +40   uint8  buffer[64]  （64 字节）
//   = 104 字节 → 用 112 对齐
//
// 对外：
//   ls_sha256_init(ctx)
//   ls_sha256_update(ctx, data, len)
//   ls_sha256_final(ctx, out32)
//   ls_sha256(data, len, out32)         一次性
//   ls_hmac_sha256(key, klen, data, dlen, out32)
//
// 注意：连山没有字节指针，按字节访问全走 ls_plat_load1/store1。
//       连山 >> 对 ls_bit64 是算术右移；我们的量都当无符号用，所以先 & 掩码再移。

module ls_net_sha256;

import ls_platform;

// ------------------------------------------------------------
// K 常量（64 个）
// ------------------------------------------------------------
open const ls_bit64 K0  = 0x428a2f98;
open const ls_bit64 K1  = 0x71374491;
open const ls_bit64 K2  = 0xb5c0fbcf;
open const ls_bit64 K3  = 0xe9b5dba5;
open const ls_bit64 K4  = 0x3956c25b;
open const ls_bit64 K5  = 0x59f111f1;
open const ls_bit64 K6  = 0x923f82a4;
open const ls_bit64 K7  = 0xab1c5ed5;
open const ls_bit64 K8  = 0xd807aa98;
open const ls_bit64 K9  = 0x12835b01;
open const ls_bit64 K10 = 0x243185be;
open const ls_bit64 K11 = 0x550c7dc3;
open const ls_bit64 K12 = 0x72be5d74;
open const ls_bit64 K13 = 0x80deb1fe;
open const ls_bit64 K14 = 0x9bdc06a7;
open const ls_bit64 K15 = 0xc19bf174;
open const ls_bit64 K16 = 0xe49b69c1;
open const ls_bit64 K17 = 0xefbe4786;
open const ls_bit64 K18 = 0x0fc19dc6;
open const ls_bit64 K19 = 0x240ca1cc;
open const ls_bit64 K20 = 0x2de92c6f;
open const ls_bit64 K21 = 0x4a7484aa;
open const ls_bit64 K22 = 0x5cb0a9dc;
open const ls_bit64 K23 = 0x76f988da;
open const ls_bit64 K24 = 0x983e5152;
open const ls_bit64 K25 = 0xa831c66d;
open const ls_bit64 K26 = 0xb00327c8;
open const ls_bit64 K27 = 0xbf597fc7;
open const ls_bit64 K28 = 0xc6e00bf3;
open const ls_bit64 K29 = 0xd5a79147;
open const ls_bit64 K30 = 0x06ca6351;
open const ls_bit64 K31 = 0x14292967;
open const ls_bit64 K32 = 0x27b70a85;
open const ls_bit64 K33 = 0x2e1b2138;
open const ls_bit64 K34 = 0x4d2c6dfc;
open const ls_bit64 K35 = 0x53380d13;
open const ls_bit64 K36 = 0x650a7354;
open const ls_bit64 K37 = 0x766a0abb;
open const ls_bit64 K38 = 0x81c2c92e;
open const ls_bit64 K39 = 0x92722c85;
open const ls_bit64 K40 = 0xa2bfe8a1;
open const ls_bit64 K41 = 0xa81a664b;
open const ls_bit64 K42 = 0xc24b8b70;
open const ls_bit64 K43 = 0xc76c51a3;
open const ls_bit64 K44 = 0xd192e819;
open const ls_bit64 K45 = 0xd6990624;
open const ls_bit64 K46 = 0xf40e3585;
open const ls_bit64 K47 = 0x106aa070;
open const ls_bit64 K48 = 0x19a4c116;
open const ls_bit64 K49 = 0x1e376c08;
open const ls_bit64 K50 = 0x2748774c;
open const ls_bit64 K51 = 0x34b0bcb5;
open const ls_bit64 K52 = 0x391c0cb3;
open const ls_bit64 K53 = 0x4ed8aa4a;
open const ls_bit64 K54 = 0x5b9cca4f;
open const ls_bit64 K55 = 0x682e6ff3;
open const ls_bit64 K56 = 0x748f82ee;
open const ls_bit64 K57 = 0x78a5636f;
open const ls_bit64 K58 = 0x84c87814;
open const ls_bit64 K59 = 0x8cc70208;
open const ls_bit64 K60 = 0x90befffa;
open const ls_bit64 K61 = 0xa4506ceb;
open const ls_bit64 K62 = 0xbef9a3f7;
open const ls_bit64 K63 = 0xc67178f2;

// 掩码
open const ls_bit64 M32 = 0xffffffff;
open const ls_bit64 SH32 = 32;

// ------------------------------------------------------------
// 位运算：右移 32 位量（先掩到 32 位，算术右移也是逻辑右移）
// ------------------------------------------------------------
open ls_bit64 ls_sha_rotr32:(ls_bit64)x, (ls_bit64)n{
    ls_bit64 v = x & M32;
    ls_bit64 a = v >> n;
    ls_bit64 b = v << (SH32 - n);
    return (a | b) & M32;
}

open ls_bit64 ls_sha_ch:(ls_bit64)x, (ls_bit64)y, (ls_bit64)z{
    ls_bit64 r = ((x & y) | ((x ^ M32) & z)) & M32;
    return r;
}

open ls_bit64 ls_sha_maj:(ls_bit64)x, (ls_bit64)y, (ls_bit64)z{
    ls_bit64 r = ((x & y) | (x & z) | (y & z)) & M32;
    return r;
}

open ls_bit64 ls_sha_sigma0:(ls_bit64)x{
    ls_bit64 a = ls_sha_rotr32:x, 2;
    ls_bit64 b = ls_sha_rotr32:x, 13;
    ls_bit64 c = ls_sha_rotr32:x, 22;
    return (a ^ b ^ c) & M32;
}

open ls_bit64 ls_sha_sigma1:(ls_bit64)x{
    ls_bit64 a = ls_sha_rotr32:x, 6;
    ls_bit64 b = ls_sha_rotr32:x, 11;
    ls_bit64 c = ls_sha_rotr32:x, 25;
    return (a ^ b ^ c) & M32;
}

open ls_bit64 ls_sha_gamma0:(ls_bit64)x{
    ls_bit64 a = ls_sha_rotr32:x, 7;
    ls_bit64 b = ls_sha_rotr32:x, 18;
    ls_bit64 c = x >> 3;
    return (a ^ b ^ c) & M32;
}

open ls_bit64 ls_sha_gamma1:(ls_bit64)x{
    ls_bit64 a = ls_sha_rotr32:x, 17;
    ls_bit64 b = ls_sha_rotr32:x, 19;
    ls_bit64 c = x >> 10;
    return (a ^ b ^ c) & M32;
}


// 读大端 32 位（SHA 用大端）
open ls_bit64 ls_sha_loadb32:(ls_bit64)p{
    ls_bit64 b0 = ls_plat_load1:p;
    ls_bit64 b1 = ls_plat_load1:(p + 1);
    ls_bit64 b2 = ls_plat_load1:(p + 2);
    ls_bit64 b3 = ls_plat_load1:(p + 3);
    return (b0 << 24) | (b1 << 16) | (b2 << 8) | b3;
}

// 写大端 32 位
open ls_bit64 ls_sha_storeb32:(ls_bit64)p, (ls_bit64)v{
    ls_plat_store1:p, ((v >> 24) & 255);
    ls_plat_store1:(p + 1), ((v >> 16) & 255);
    ls_plat_store1:(p + 2), ((v >> 8) & 255);
    ls_plat_store1:(p + 3), (v & 255);
    return 0;
}

// ------------------------------------------------------------
// ctx 布局访问
//   state[i]  @ ctx + i*4   (存 32 位值，用 storeu32/loadu32)
//   bitcount  @ ctx + 32    (u64)
//   buffer    @ ctx + 40     (64 字节)
// ------------------------------------------------------------
open ls_bit64 ls_sha_init:(ls_bit64)ctx{
    ls_plat_storeu32:(ctx + 0), 0x6a09e667;
    ls_plat_storeu32:(ctx + 4), 0xbb67ae85;
    ls_plat_storeu32:(ctx + 8), 0x3c6ef372;
    ls_plat_storeu32:(ctx + 12), 0xa54ff53a;
    ls_plat_storeu32:(ctx + 16), 0x510e527f;
    ls_plat_storeu32:(ctx + 20), 0x9b05688c;
    ls_plat_storeu32:(ctx + 24), 0x1f83d9ab;
    ls_plat_storeu32:(ctx + 28), 0x5be0cd19;
    ls_plat_store64:(ctx + 32), 0;
    return 0;
}

// ------------------------------------------------------------
// transform：处理一个 64 字节块
//   data 是指针（64 字节）
//   用 16 个 ls_bit64 存 w[0..15]（全部掩 32 位）
// ------------------------------------------------------------
open ls_bit64 ls_sha_transform:(ls_bit64)ctx, (ls_bit64)data{
    // 读 16 个 32 位大端字（w0..w15）
    ls_bit64 w0  = ls_sha_loadb32:(data + 0);
    ls_bit64 w1  = ls_sha_loadb32:(data + 4);
    ls_bit64 w2  = ls_sha_loadb32:(data + 8);
    ls_bit64 w3  = ls_sha_loadb32:(data + 12);
    ls_bit64 w4  = ls_sha_loadb32:(data + 16);
    ls_bit64 w5  = ls_sha_loadb32:(data + 20);
    ls_bit64 w6  = ls_sha_loadb32:(data + 24);
    ls_bit64 w7  = ls_sha_loadb32:(data + 28);
    ls_bit64 w8  = ls_sha_loadb32:(data + 32);
    ls_bit64 w9  = ls_sha_loadb32:(data + 36);
    ls_bit64 w10 = ls_sha_loadb32:(data + 40);
    ls_bit64 w11 = ls_sha_loadb32:(data + 44);
    ls_bit64 w12 = ls_sha_loadb32:(data + 48);
    ls_bit64 w13 = ls_sha_loadb32:(data + 52);
    ls_bit64 w14 = ls_sha_loadb32:(data + 56);
    ls_bit64 w15 = ls_sha_loadb32:(data + 60);

    // 扩展 w16..w63 要 48 个 —— 连山变量名多，改成「逐轮滚动」：
    // 用一组 16 个槽 w[0..15] 循环替换（标准写法）
    // 为了简洁，我们把「扩展」和「压缩」合并到一个 64 轮循环里。
    ls_bit64 a = ls_plat_loadu32:(ctx + 0);
    ls_bit64 b = ls_plat_loadu32:(ctx + 4);
    ls_bit64 c = ls_plat_loadu32:(ctx + 8);
    ls_bit64 d = ls_plat_loadu32:(ctx + 12);
    ls_bit64 e = ls_plat_loadu32:(ctx + 16);
    ls_bit64 f = ls_plat_loadu32:(ctx + 20);
    ls_bit64 g = ls_plat_loadu32:(ctx + 24);
    ls_bit64 h = ls_plat_loadu32:(ctx + 28);

    // 16 个槽数组：用 arena 指针存（运行时分配？不行，此处不该分配）
    // 用 16 个 ls_bit64 变量直接轮转：w0..w15
    // 每轮：t1 = h + sigma1(e) + ch(e,f,g) + K[i] + w[i%16]
    //       w_next = w[i%16] + sigma0(w[(i+1)%16]) + w[(i+9)%16] + gamma0(w[(i+14)%16])
    // 为了少写 16 个分支，用「指针数组」：w 是一个 arena 上的 16*8 字节？
    // 这里用最直接做法：用 16 个 ls_bit64 槽变量 + 轮次求模判断 —— 太啰嗦。
    //
    // 折中：把 w[16] 存到 ctx 之后的临时区（调用方给 ctx 预留了空间：
    //       ctx 112 字节 + 之后 128 字节 w 区 = 240 字节）。
    // 这样实现干净。约定：ctx 至少 256 字节（见 ls_net_sha256.h 说明）。
    ls_bit64 wb = ctx + 112;
    ls_sha_storeb32:(wb + 0), w0;
    ls_sha_storeb32:(wb + 4), w1;
    ls_sha_storeb32:(wb + 8), w2;
    ls_sha_storeb32:(wb + 12), w3;
    ls_sha_storeb32:(wb + 16), w4;
    ls_sha_storeb32:(wb + 20), w5;
    ls_sha_storeb32:(wb + 24), w6;
    ls_sha_storeb32:(wb + 28), w7;
    ls_sha_storeb32:(wb + 32), w8;
    ls_sha_storeb32:(wb + 36), w9;
    ls_sha_storeb32:(wb + 40), w10;
    ls_sha_storeb32:(wb + 44), w11;
    ls_sha_storeb32:(wb + 48), w12;
    ls_sha_storeb32:(wb + 52), w13;
    ls_sha_storeb32:(wb + 56), w14;
    ls_sha_storeb32:(wb + 60), w15;

    ls_bit64 i = 0;
    loop (; i < 64 ; ; ;) {
        ls_bit64 wi = 0;
        wi = ls_sha_loadb32:(wb + i * 4);
        or (i >= 16) {
            ls_bit64 i15 = i - 15;
            ls_bit64 i16 = i - 16;
            ls_bit64 i2  = i - 2;
            ls_bit64 i7  = i - 7;
            ls_bit64 v15 = ls_sha_loadb32:(wb + i15 * 4);
            ls_bit64 v16 = ls_sha_loadb32:(wb + i16 * 4);
            ls_bit64 v2  = ls_sha_loadb32:(wb + i2 * 4);
            ls_bit64 v7x = ls_sha_loadb32:(wb + i7 * 4);
            ls_bit64 sg0 = ls_sha_gamma0:v15;
            ls_bit64 sg1 = ls_sha_gamma1:v2;
            wi = ((sg0 + v16 + sg1 + v7x) & M32);
            ls_sha_storeb32:(wb + i * 4), wi;
        };
        ls_bit64 idxk = i;
        ls_bit64 ki = ls_sha_k_at:idxk;
        ls_bit64 sq1 = ls_sha_sigma1:e;
        ls_bit64 chv = ls_sha_ch:e, f, g;
        ls_bit64 t1 = (h + sq1 + chv + ki + wi) & M32;
        ls_bit64 sq0 = ls_sha_sigma0:a;
        ls_bit64 majv = ls_sha_maj:a, b, c;
        ls_bit64 t2 = (sq0 + majv) & M32;
        h = g;
        g = f;
        f = e;
        e = (d + t1) & M32;
        d = c;
        c = b;
        b = a;
        a = (t1 + t2) & M32;
        i = i + 1;
    };

    ls_bit64 v0 = ls_plat_loadu32:(ctx + 0);
    ls_plat_storeu32:(ctx + 0), ((v0 + a) & M32);
    ls_bit64 v1 = ls_plat_loadu32:(ctx + 4);
    ls_plat_storeu32:(ctx + 4), ((v1 + b) & M32);
    ls_bit64 v2b = ls_plat_loadu32:(ctx + 8);
    ls_plat_storeu32:(ctx + 8), ((v2b + c) & M32);
    ls_bit64 v3 = ls_plat_loadu32:(ctx + 12);
    ls_plat_storeu32:(ctx + 12), ((v3 + d) & M32);
    ls_bit64 v4 = ls_plat_loadu32:(ctx + 16);
    ls_plat_storeu32:(ctx + 16), ((v4 + e) & M32);
    ls_bit64 v5 = ls_plat_loadu32:(ctx + 20);
    ls_plat_storeu32:(ctx + 20), ((v5 + f) & M32);
    ls_bit64 v6 = ls_plat_loadu32:(ctx + 24);
    ls_plat_storeu32:(ctx + 24), ((v6 + g) & M32);
    ls_bit64 v7 = ls_plat_loadu32:(ctx + 28);
    ls_plat_storeu32:(ctx + 28), ((v7 + h) & M32);
    return 0;
}

// ------------------------------------------------------------
// K 表访问：用 64 个常量写太啰嗦，改用「读常量数组」是不可能的（没有数组字面量）。
// 用一个 if 链（of 链）按 i 返回。
// ------------------------------------------------------------
open ls_bit64 ls_sha_k_at:(ls_bit64)i{
    or (i == 0)  { return K0; };
    or (i == 1)  { return K1; };
    or (i == 2)  { return K2; };
    or (i == 3)  { return K3; };
    or (i == 4)  { return K4; };
    or (i == 5)  { return K5; };
    or (i == 6)  { return K6; };
    or (i == 7)  { return K7; };
    or (i == 8)  { return K8; };
    or (i == 9)  { return K9; };
    or (i == 10) { return K10; };
    or (i == 11) { return K11; };
    or (i == 12) { return K12; };
    or (i == 13) { return K13; };
    or (i == 14) { return K14; };
    or (i == 15) { return K15; };
    or (i == 16) { return K16; };
    or (i == 17) { return K17; };
    or (i == 18) { return K18; };
    or (i == 19) { return K19; };
    or (i == 20) { return K20; };
    or (i == 21) { return K21; };
    or (i == 22) { return K22; };
    or (i == 23) { return K23; };
    or (i == 24) { return K24; };
    or (i == 25) { return K25; };
    or (i == 26) { return K26; };
    or (i == 27) { return K27; };
    or (i == 28) { return K28; };
    or (i == 29) { return K29; };
    or (i == 30) { return K30; };
    or (i == 31) { return K31; };
    or (i == 32) { return K32; };
    or (i == 33) { return K33; };
    or (i == 34) { return K34; };
    or (i == 35) { return K35; };
    or (i == 36) { return K36; };
    or (i == 37) { return K37; };
    or (i == 38) { return K38; };
    or (i == 39) { return K39; };
    or (i == 40) { return K40; };
    or (i == 41) { return K41; };
    or (i == 42) { return K42; };
    or (i == 43) { return K43; };
    or (i == 44) { return K44; };
    or (i == 45) { return K45; };
    or (i == 46) { return K46; };
    or (i == 47) { return K47; };
    or (i == 48) { return K48; };
    or (i == 49) { return K49; };
    or (i == 50) { return K50; };
    or (i == 51) { return K51; };
    or (i == 52) { return K52; };
    or (i == 53) { return K53; };
    or (i == 54) { return K54; };
    or (i == 55) { return K55; };
    or (i == 56) { return K56; };
    or (i == 57) { return K57; };
    or (i == 58) { return K58; };
    or (i == 59) { return K59; };
    or (i == 60) { return K60; };
    or (i == 61) { return K61; };
    or (i == 62) { return K62; };
    return K63;
}

// ------------------------------------------------------------
// update(ctx, data, len)
//   buffer 区在 ctx+40，已用字节数 = (bitcount >> 3) & 63
// ------------------------------------------------------------
open ls_bit64 ls_sha_update:(ls_bit64)ctx, (ls_bit64)data, (ls_bit64)len{
    ls_bit64 bc = ls_plat_loadu64:(ctx + 32);
    ls_bit64 used = (bc >> 3) & 63;
    ls_bit64 i = 0;
    loop (; i < len ; ; ;) {
        ls_bit64 b = ls_plat_load1:(data + i);
        ls_plat_store1:(ctx + 40 + used), b;
        used = used + 1;
        bc = bc + 8;
        or (used == 64) {
            ls_sha_transform:ctx, (ctx + 40);
            used = 0;
        };
        i = i + 1;
    };
    ls_plat_storeu64:(ctx + 32), bc;
    return 0;
}

// ------------------------------------------------------------
// final(ctx, out32)
// ------------------------------------------------------------
open ls_bit64 ls_sha_final:(ls_bit64)ctx, (ls_bit64)out{
    ls_bit64 bc = ls_plat_loadu64:(ctx + 32);
    ls_bit64 used = (bc >> 3) & 63;

    // 追加 0x80
    ls_plat_store1:(ctx + 40 + used), 0x80;
    used = used + 1;

    // 如果放不下长度（只剩 < 8 字节），补零到 64 再 transform
    or (used > 56) {
        loop (; used < 64 ; ; ;) {
            ls_plat_store1:(ctx + 40 + used), 0;
            used = used + 1;
        };
        ls_sha_transform:ctx, (ctx + 40);
        used = 0;
    };
    loop (; used < 56 ; ; ;) {
        ls_plat_store1:(ctx + 40 + used), 0;
        used = used + 1;
    };
    // 写 bitcount 大端到 buffer[56..63]
    ls_plat_store1:(ctx + 40 + 56), ((bc >> 56) & 255);
    ls_plat_store1:(ctx + 40 + 57), ((bc >> 48) & 255);
    ls_plat_store1:(ctx + 40 + 58), ((bc >> 40) & 255);
    ls_plat_store1:(ctx + 40 + 59), ((bc >> 32) & 255);
    ls_plat_store1:(ctx + 40 + 60), ((bc >> 24) & 255);
    ls_plat_store1:(ctx + 40 + 61), ((bc >> 16) & 255);
    ls_plat_store1:(ctx + 40 + 62), ((bc >> 8) & 255);
    ls_plat_store1:(ctx + 40 + 63), (bc & 255);
    ls_sha_transform:ctx, (ctx + 40);

    // 输出 8 个 32 位大端
    ls_bit64 i = 0;
    loop (; i < 8 ; ; ;) {
        ls_bit64 v = ls_plat_loadu32:(ctx + i * 4);
        ls_plat_store1:(out + i * 4 + 0), v:((v >> 24) & 255);
        ls_plat_store1:(out + i * 4 + 1), v:((v >> 16) & 255);
        ls_plat_store1:(out + i * 4 + 2), v:((v >> 8) & 255);
        ls_plat_store1:(out + i * 4 + 3), v:(v & 255);
        i = i + 1;
    };
    return 0;
}

// ------------------------------------------------------------
// 一次性 sha256(data, len, out)
//   ctx 用静态区的 256 字节（arena 太麻烦）—— 用 .bss 的 256 字节？
//   连山有模块级变量（对 import 方不可见，但本模块可用）。
// ------------------------------------------------------------
// 模块级静态 ctx（256 字节，够：112 头 + 128 w 区 = 240）
// 连山模块级变量：不是数组字面量，得用某种方式…… 用函数内 ls_alloc？
// 这里直接让调用方传 ctx（arena）。提供 ls_sha256(data, len, out, ctx)。

open ls_bit64 ls_sha256_with_ctx:(ls_bit64)data, (ls_bit64)len, (ls_bit64)out, (ls_bit64)ctx{
    ls_sha_init:ctx;
    ls_sha_update:ctx, data, len;
    ls_sha_final:ctx, out;
    return 0;
}

// ------------------------------------------------------------
// HMAC-SHA256(key, klen, data, dlen, out32)
//   ctx 需要两个：内层、外层（或复用同一个，串行）
// ------------------------------------------------------------
open ls_bit64 ls_hmac_sha256:(ls_bit64)key, (ls_bit64)klen, (ls_bit64)data, (ls_bit64)dlen, (ls_bit64)out, (ls_bit64)ctx{
    // 如果 key 长度 > 64，先 hash(key) 成 32 字节
    ls_bit64 kbuf = ctx + 512;   // key 块 64 字节（ctx 要 ≥ 384 字节）
    ls_bit64 klen2 = klen;
    ls_bit64 i = 0;
    or (klen > 64) {
        ls_sha_init:ctx;
        ls_sha_update:ctx, key, klen;
        ls_sha_final:ctx, kbuf;
        i = 32;
        loop (; i < 64 ; ; ;) {
            ls_plat_store1:(kbuf + i), 0;
            i = i + 1;
        };
        klen2 = 32;
    };
    // 把 key 复制到 kbuf（仅当 klen<=64；klen>64 的情况已经在上面 hash 到 kbuf）
    or (klen <= 64) {
        i = 0;
        loop (; i < klen ; ; ;) {
            ls_bit64 kbv = ls_plat_load1:(key + i);
            ls_plat_store1:(kbuf + i), kbv;
            i = i + 1;
        };
    };
    // kbuf 剩余补 0
    i = klen2;
    loop (; i < 64 ; ; ;) {
        ls_plat_store1:(kbuf + i), 0;
        i = i + 1;
    };
    // 内层：H(K^ipad || data)
    ls_bit64 ipad = ctx + 576;   // 64 字节
    i = 0;
    loop (; i < 64 ; ; ;) {
        ls_bit64 kb = ls_plat_load1:(kbuf + i);
        ls_bit64 v = kb ^ 0x36;
        ls_plat_store1:(ipad + i), v;
        i = i + 1;
    };
    ls_bit64 inner = ctx + 640;  // 32 字节
    ls_sha_init:ctx;
    ls_sha_update:ctx, ipad, 64;
    ls_sha_update:ctx, data, dlen;
    ls_sha_final:ctx, inner;
    // 外层：H(K^opad || inner)
    ls_bit64 opad = ctx + 672;   // 64 字节
    i = 0;
    loop (; i < 64 ; ; ;) {
        ls_bit64 kb2 = ls_plat_load1:(kbuf + i);
        ls_bit64 vx2 = kb2 ^ 0x5c;
        ls_plat_store1:(opad + i), vx2;
        i = i + 1;
    };
    ls_sha_init:ctx;
    ls_sha_update:ctx, opad, 64;
    ls_sha_update:ctx, inner, 32;
    ls_sha_final:ctx, out;
    return 0;
}


