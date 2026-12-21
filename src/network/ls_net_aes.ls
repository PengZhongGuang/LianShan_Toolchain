// ls_net_aes.ls
// 连山版 AES-128（FIPS-197），从 QHTAes.c 语义重写，只用 ls_plat_*
//
// 约定：因为连山没有数组字面量，sbox/rsbox 用 16 个 64 位字（每个字 8 字节）存成常量，
//       在 aes_init_tables(tbl) 里展开到调用方给的 512 字节缓冲区（sbox 256 + rsbox 256）。
//       也可以直接用 ls_aes_sbox_get(i) 逐字节取（走字移位）。
//
// 对外：
//   ls_aes_tables_init(tbl)                        tbl = 512 字节（sbox[256] + rsbox[256]）
//   ls_aes_key_expand(ctx, key16, tbl)             ctx = 176 字节（11*4 个 u32 = 44 words）
//   ls_aes_encrypt_block(ctx, in16, out16, tbl)
//   ls_aes_decrypt_block(ctx, in16, out16, tbl)
//   ls_aes_encrypt_cbc(ctx, in, len, iv16, out, tbl)
//   ls_aes_decrypt_cbc(ctx, in, len, iv16, out, tbl)
//
// 说明：ctx 用 ls_plat_storeu32 存（小端）—— round key 的内部表示与字节顺序无关，
//       只需要自洽。

module ls_net_aes;

import ls_platform;

// ------------------------------------------------------------
// sbox（256 字节，16 个 u64：每 u64 = 8 个字节，从低位起是 sbox[8k..8k+7]）
// ------------------------------------------------------------
open const ls_bit64 SB0  = 0xc56f6bf27b777c63;
open const ls_bit64 SB1  = 0x76abd7fe2b670130;
open const ls_bit64 SB2  = 0xf04759fa7dc982ca;
open const ls_bit64 SB3  = 0xc072a49cafa2d4ad;
open const ls_bit64 SB4  = 0xccf73f362693fdb7;
open const ls_bit64 SB5  = 0x1531d871f1e5a534;
open const ls_bit64 SB6  = 0x9a059618c323c704;
open const ls_bit64 SB7  = 0x75b227ebe2801207;
open const ls_bit64 SB8  = 0xa05a6e1b1a2c8309;
open const ls_bit64 SB9  = 0x842fe329b3d63b52;
open const ls_bit64 SB10 = 0x5bb1fc20ed00d153;
open const ls_bit64 SB11 = 0xcf584c4a39becb6a;
open const ls_bit64 SB12 = 0x85334d43fbaaefd0;
open const ls_bit64 SB13 = 0xa89f3c507f02f945;
open const ls_bit64 SB14 = 0xf5389d928f40a351;
open const ls_bit64 SB15 = 0xd2f3ff1021dab6bc;
open const ls_bit64 SB16 = 0x1744975fec130ccd;
open const ls_bit64 SB17 = 0x73195d643d7ea7c4;
open const ls_bit64 SB18 = 0x88902a22dc4f8160;
open const ls_bit64 SB19 = 0xdb0b5ede14b8ee46;
open const ls_bit64 SB20 = 0x5c2406490a3a32e0;
open const ls_bit64 SB21 = 0x79e4959162acd3c2;
open const ls_bit64 SB22 = 0xa94ed58d6d37c8e7;
open const ls_bit64 SB23 = 0x08ae7a65eaf4566c;
open const ls_bit64 SB24 = 0xc6b4a61c2e2578ba;
open const ls_bit64 SB25 = 0x8a8bbd4b1f74dde8;
open const ls_bit64 SB26 = 0x0ef6034866b53e70;
open const ls_bit64 SB27 = 0x9e1dc186b9573561;
open const ls_bit64 SB28 = 0x948ed9691198f8e1;
open const ls_bit64 SB29 = 0xdf2855cee9871e9b;
open const ls_bit64 SB30 = 0x6842e6bf0d89a18c;
open const ls_bit64 SB31 = 0x16bb54b00f2d9941;

// rsbox（逆 sbox，32 个 u64）
open const ls_bit64 RB0 = 0x38a53630d56a0952;
open const ls_bit64 RB1 = 0xfbd7f3819ea340bf;
open const ls_bit64 RB2 = 0x87ff2f9b8239e37c;
open const ls_bit64 RB3 = 0xcbe9dec444438e34;
open const ls_bit64 RB4 = 0x3d23c2a632947b54;
open const ls_bit64 RB5 = 0x4ec3fa420b954cee;
open const ls_bit64 RB6 = 0xb224d92866a12e08;
open const ls_bit64 RB7 = 0x25d18b6d49a25b76;
open const ls_bit64 RB8 = 0x1698688664f6f872;
open const ls_bit64 RB9 = 0x92b6655dcc5ca4d4;
open const ls_bit64 RB10 = 0xdab9edfd5048706c;
open const ls_bit64 RB11 = 0x849d8da75746155e;
open const ls_bit64 RB12 = 0x0ad3bc8c00abd890;
open const ls_bit64 RB13 = 0x0645b3b80558e4f7;
open const ls_bit64 RB14 = 0x020f3fca8f1e2cd0;
open const ls_bit64 RB15 = 0x6b8a130103bdafc1;
open const ls_bit64 RB16 = 0xeadc674f4111913a;
open const ls_bit64 RB17 = 0x73e6b4f0cecff297;
open const ls_bit64 RB18 = 0x8535ade72274ac96;
open const ls_bit64 RB19 = 0x6edf751ce837f9e2;
open const ls_bit64 RB20 = 0x89c5291d711af147;
open const ls_bit64 RB21 = 0x1bbe18aa0e62b76f;
open const ls_bit64 RB22 = 0x2079d2c64b3e56fc;
open const ls_bit64 RB23 = 0xf45acd78fec0db9a;
open const ls_bit64 RB24 = 0x31c7078833a8dd1f;
open const ls_bit64 RB25 = 0x5fec8027591012b1;
open const ls_bit64 RB26 = 0x0d4ab519a97f5160;
open const ls_bit64 RB27 = 0xef9cc9939f7ae52d;
open const ls_bit64 RB28 = 0xb0f52aae4d3be0a0;
open const ls_bit64 RB29 = 0x619953833cbbebc8;
open const ls_bit64 RB30 = 0x26d677ba7e042b17;
open const ls_bit64 RB31 = 0x7d0c2155631469e1;

// ------------------------------------------------------------
// 轮常数 rcon（4 字节大端）—— 只需要每轮第一个字节
// ------------------------------------------------------------
open const ls_bit64 RC0 = 0x01;
open const ls_bit64 RC1 = 0x02;
open const ls_bit64 RC2 = 0x04;
open const ls_bit64 RC3 = 0x08;
open const ls_bit64 RC4 = 0x10;
open const ls_bit64 RC5 = 0x20;
open const ls_bit64 RC6 = 0x40;
open const ls_bit64 RC7 = 0x80;
open const ls_bit64 RC8 = 0x1b;
open const ls_bit64 RC9 = 0x36;

open const ls_bit64 M8 = 0xff;

open ls_bit64 ls_aes_rcon:(ls_bit64)i{
    or (i == 0) { return RC0; };
    or (i == 1) { return RC1; };
    or (i == 2) { return RC2; };
    or (i == 3) { return RC3; };
    or (i == 4) { return RC4; };
    or (i == 5) { return RC5; };
    or (i == 6) { return RC6; };
    or (i == 7) { return RC7; };
    or (i == 8) { return RC8; };
    return RC9;
}

// ------------------------------------------------------------
// 取 sbox 第 i 个字节（从 16 个 u64 常量取）
// ------------------------------------------------------------
open ls_bit64 ls_aes_sbox_word:(ls_bit64)k{
    or (k == 0)  { return SB0; };
    or (k == 1)  { return SB1; };
    or (k == 2)  { return SB2; };
    or (k == 3)  { return SB3; };
    or (k == 4)  { return SB4; };
    or (k == 5)  { return SB5; };
    or (k == 6)  { return SB6; };
    or (k == 7)  { return SB7; };
    or (k == 8)  { return SB8; };
    or (k == 9)  { return SB9; };
    or (k == 10) { return SB10; };
    or (k == 11) { return SB11; };
    or (k == 12) { return SB12; };
    or (k == 13) { return SB13; };
    or (k == 14) { return SB14; };
    or (k == 15) { return SB15; };
    or (k == 16) { return SB16; };
    or (k == 17) { return SB17; };
    or (k == 18) { return SB18; };
    or (k == 19) { return SB19; };
    or (k == 20) { return SB20; };
    or (k == 21) { return SB21; };
    or (k == 22) { return SB22; };
    or (k == 23) { return SB23; };
    or (k == 24) { return SB24; };
    or (k == 25) { return SB25; };
    or (k == 26) { return SB26; };
    or (k == 27) { return SB27; };
    or (k == 28) { return SB28; };
    or (k == 29) { return SB29; };
    or (k == 30) { return SB30; };
    return SB31;
}

open ls_bit64 ls_aes_rsbox_word:(ls_bit64)k{
    or (k == 0)  { return RB0; };
    or (k == 1)  { return RB1; };
    or (k == 2)  { return RB2; };
    or (k == 3)  { return RB3; };
    or (k == 4)  { return RB4; };
    or (k == 5)  { return RB5; };
    or (k == 6)  { return RB6; };
    or (k == 7)  { return RB7; };
    or (k == 8)  { return RB8; };
    or (k == 9)  { return RB9; };
    or (k == 10) { return RB10; };
    or (k == 11) { return RB11; };
    or (k == 12) { return RB12; };
    or (k == 13) { return RB13; };
    or (k == 14) { return RB14; };
    or (k == 15) { return RB15; };
    or (k == 16) { return RB16; };
    or (k == 17) { return RB17; };
    or (k == 18) { return RB18; };
    or (k == 19) { return RB19; };
    or (k == 20) { return RB20; };
    or (k == 21) { return RB21; };
    or (k == 22) { return RB22; };
    or (k == 23) { return RB23; };
    or (k == 24) { return RB24; };
    or (k == 25) { return RB25; };
    or (k == 26) { return RB26; };
    or (k == 27) { return RB27; };
    or (k == 28) { return RB28; };
    or (k == 29) { return RB29; };
    or (k == 30) { return RB30; };
    return RB31;
}

// 用 sbox 字查（x = 0..255）
open ls_bit64 ls_aes_sbox_byte:(ls_bit64)x{
    ls_bit64 w = (x >> 3) & 31;
    ls_bit64 b = x & 7;
    ls_bit64 word = ls_aes_sbox_word:w;
    return (word >> (b * 8)) & 255;
}

// ------------------------------------------------------------
// 展开 sbox 到 tbl（256 字节）
// ------------------------------------------------------------
open ls_bit64 ls_aes_sbox_expand:(ls_bit64)tbl{
    ls_bit64 k = 0;
    loop (; k < 32 ; ; ;) {
        ls_bit64 word = ls_aes_sbox_word:k;
        ls_bit64 j = 0;
        loop (; j < 8 ; ; ;) {
            ls_bit64 b = (word >> (j * 8)) & 255;
            ls_plat_store1:(tbl + k * 8 + j), v:b;
            j = j + 1;
        };
        k = k + 1;
    };
    return 0;
}

// 逆 sbox：用 sbox 反查（不做 rbox 表：每次 256 次循环比较慢，但对测试够用；
//        也可以后面加 rsbox 常量）

// ------------------------------------------------------------
// AES-128 key expansion：ctx = 176 字节（44 个 u32，小端）
//   key = 16 字节
// ------------------------------------------------------------
open ls_bit64 ls_aes_expand_key:(ls_bit64)ctx, key:(ls_bit64)key{
    // 前 4 个字 = key（按字节拼大端？—— 用「按字节装 32 位」的自洽方式：
    //   我们用 u32 = key[4i]<<24 | key[4i+1]<<16 | key[4i+2]<<8 | key[4i+3]（即大端）
    //   然后 storeu32 存的是小端字节序 —— 没关系，只要读回一致即可。
    //   为了简单，所有 4 字节 word 内部都用「大端数值」表示，用 storeu32 存。
    ls_bit64 k0 = ls_plat_load1:key;
    ls_bit64 k1 = ls_plat_load1:(key + 1);
    ls_bit64 k2 = ls_plat_load1:(key + 2);
    ls_bit64 k3 = ls_plat_load1:(key + 3);
    ls_bit64 w0 = (k0 << 24) | (k1 << 16) | (k2 << 8) | k3;
    ls_bit64 k4 = ls_plat_load1:(key + 4);
    ls_bit64 k5 = ls_plat_load1:(key + 5);
    ls_bit64 k6 = ls_plat_load1:(key + 6);
    ls_bit64 k7 = ls_plat_load1:(key + 7);
    ls_bit64 w1 = (k4 << 24) | (k5 << 16) | (k6 << 8) | k7;
    ls_bit64 k8 = ls_plat_load1:(key + 8);
    ls_bit64 k9 = ls_plat_load1:(key + 9);
    ls_bit64 k10 = ls_plat_load1:(key + 10);
    ls_bit64 k11 = ls_plat_load1:(key + 11);
    ls_bit64 w2 = (k8 << 24) | (k9 << 16) | (k10 << 8) | k11;
    ls_bit64 k12 = ls_plat_load1:(key + 12);
    ls_bit64 k13 = ls_plat_load1:(key + 13);
    ls_bit64 k14 = ls_plat_load1:(key + 14);
    ls_bit64 k15 = ls_plat_load1:(key + 15);
    ls_bit64 w3 = (k12 << 24) | (k13 << 16) | (k14 << 8) | k15;
    ls_plat_storeu32:ctx, v:w0;
    ls_plat_storeu32:(ctx + 4), v:w1;
    ls_plat_storeu32:(ctx + 8), v:w2;
    ls_plat_storeu32:(ctx + 12), v:w3;

    // 展开后面 40 个 word（i=4..43）
    ls_bit64 i = 4;
    loop (; i < 44 ; ; ;) {
        ls_bit64 temp = ls_plat_loadu32:(ctx + (i - 1) * 4);
        ls_bit64 im = i & 3;
        or (im == 0) {
            // rot_word（左旋 8 位），sub_word，xor rcon
            ls_bit64 r = ((temp << 8) | ((temp >> 24) & 255)) & 0xffffffff;
            ls_bit64 b0 = ls_aes_sbox_byte:((r >> 24) & 255);
            ls_bit64 b1 = ls_aes_sbox_byte:((r >> 16) & 255);
            ls_bit64 b2 = ls_aes_sbox_byte:((r >> 8) & 255);
            ls_bit64 b3 = ls_aes_sbox_byte:(r & 255);
            temp = (b0 << 24) | (b1 << 16) | (b2 << 8) | b3;
            ls_bit64 ri = i / 4 - 1;
            ls_bit64 rc = ls_aes_rcon:ri;
            temp = temp ^ (rc << 24);
        };
        ls_bit64 prev = ls_plat_loadu32:(ctx + (i - 4) * 4);
        ls_bit64 nw = prev ^ temp;
        ls_plat_storeu32:(ctx + i * 4), v:nw;
        i = i + 1;
    };
    return 0;
}

// ------------------------------------------------------------
// GF(2^8) 乘法（AES 的 gmul，0x11b 多项式）
// ------------------------------------------------------------
open ls_bit64 ls_aes_gmul:(ls_bit64)a, b:(ls_bit64)b{
    ls_bit64 p = 0;
    ls_bit64 aa = a;
    ls_bit64 bb = b;
    ls_bit64 i = 0;
    loop (; i < 8 ; ; ;) {
        or ((bb & 1) != 0) {
            p = p ^ aa;
        };
        ls_bit64 hi = aa & 0x80;
        aa = (aa << 1) & 0xff;
        or (hi != 0) {
            aa = aa ^ 0x1b;
        };
        bb = bb >> 1;
        i = i + 1;
    };
    return p;
}

// ------------------------------------------------------------
// AES 加密一块（16 字节）
//   state 用 16 字节数组（arena），列主序：s[r + 4c]
//   我们内部用 16 个字节存 state（小端按字节读）
// ------------------------------------------------------------
open ls_bit64 ls_aes_encrypt_block:(ls_bit64)ctx, inp:(ls_bit64)inp, outp:(ls_bit64)outp, tbl:(ls_bit64)tbl{
    // 读 16 字节 state（列主序：s[0]=inp[0] .. s[15]=inp[15]）
    ls_bit64 state = tbl + 512;   // state 区（tbl+512）
    ls_bit64 i = 0;
    loop (; i < 16 ; ; ;) {
        ls_bit64 ib = ls_plat_load1:(inp + i);
        ls_plat_store1:(state + i), v:ib;
        i = i + 1;
    };
    // AddRoundKey(0)
    ls_bit64 rk0 = ls_plat_loadu32:ctx;
    ls_aes_add_round_key:state, rk:(ctx + 0);

    // 9 轮
    ls_bit64 r = 1;
    loop (; r < 10 ; ; ;) {
        ls_aes_sub_bytes:state, tbl:tbl;
        ls_aes_shift_rows:state;
        ls_aes_mix_columns:state;
        ls_aes_add_round_key:state, rk:(ctx + r * 16);
        r = r + 1;
    };
    // 最后一轮
    ls_aes_sub_bytes:state, tbl:tbl;
    ls_aes_shift_rows:state;
    ls_aes_add_round_key:state, rk:(ctx + 10 * 16);

    // 输出
    i = 0;
    loop (; i < 16 ; ; ;) {
        ls_bit64 ob = ls_plat_load1:(state + i);
        ls_plat_store1:(outp + i), v:ob;
        i = i + 1;
    };
    return 0;
}

// ------------------------------------------------------------
// AddRoundKey（state 16 字节，rk 16 字节）
// ------------------------------------------------------------
open ls_bit64 ls_aes_add_round_key:(ls_bit64)state, rk:(ls_bit64)rk{
    // rk 是 4 个「大端数值的 u32」，存的时候是 storeu32（小端字节序）。
    // 所以按字节读会反序——这里读 u32 再按大端拆成 4 个字节。
    ls_bit64 c = 0;
    loop (; c < 4 ; ; ;) {
        ls_bit64 w = ls_plat_loadu32:(rk + c * 4);
        ls_bit64 b0 = (w >> 24) & 255;
        ls_bit64 b1 = (w >> 16) & 255;
        ls_bit64 b2 = (w >> 8) & 255;
        ls_bit64 b3 = w & 255;
        ls_bit64 a0 = ls_plat_load1:(state + c * 4);
        ls_bit64 a1 = ls_plat_load1:(state + c * 4 + 1);
        ls_bit64 a2 = ls_plat_load1:(state + c * 4 + 2);
        ls_bit64 a3 = ls_plat_load1:(state + c * 4 + 3);
        ls_plat_store1:(state + c * 4), v:(a0 ^ b0);
        ls_plat_store1:(state + c * 4 + 1), v:(a1 ^ b1);
        ls_plat_store1:(state + c * 4 + 2), v:(a2 ^ b2);
        ls_plat_store1:(state + c * 4 + 3), v:(a3 ^ b3);
        c = c + 1;
    };
    return 0;
}

// ------------------------------------------------------------
// SubBytes
// ------------------------------------------------------------
open ls_bit64 ls_aes_sub_bytes:(ls_bit64)state, tbl:(ls_bit64)tbl{
    ls_bit64 i = 0;
    loop (; i < 16 ; ; ;) {
        ls_bit64 v = ls_plat_load1:(state + i);
        ls_bit64 sb = ls_plat_load1:(tbl + v);
        ls_plat_store1:(state + i), v:sb;
        i = i + 1;
    };
    return 0;
}

// ------------------------------------------------------------
// ShiftRows（state 列主序：行 r 的 4 个字节是 s[r], s[r+4], s[r+8], s[r+12]）
// ------------------------------------------------------------
open ls_bit64 ls_aes_shift_rows:(ls_bit64)state{
    // 行 0：不动
    // 行 1：左移 1 → w1= s5 s9 s13 s1  (列顺序 0..3 用 s[1],s[5],s[9],s[13] 轮换)
    ls_bit64 t0 = ls_plat_load1:(state + 1);
    ls_bit64 t1 = ls_plat_load1:(state + 5);
    ls_bit64 t2 = ls_plat_load1:(state + 9);
    ls_bit64 t3 = ls_plat_load1:(state + 13);
    ls_plat_store1:(state + 1), v:t1;
    ls_plat_store1:(state + 5), v:t2;
    ls_plat_store1:(state + 9), v:t3;
    ls_plat_store1:(state + 13), v:t0;

    // 行 2：左移 2 → s2<->s10, s6<->s14
    ls_bit64 u0 = ls_plat_load1:(state + 2);
    ls_bit64 u1 = ls_plat_load1:(state + 6);
    ls_bit64 u2 = ls_plat_load1:(state + 10);
    ls_bit64 u3 = ls_plat_load1:(state + 14);
    ls_plat_store1:(state + 2), v:u2;
    ls_plat_store1:(state + 6), v:u3;
    ls_plat_store1:(state + 10), v:u0;
    ls_plat_store1:(state + 14), v:u1;

    // 行 3：左移 3（=右移1）→ s3←s15, s15←s11, s11←s7, s7←s3
    ls_bit64 v0 = ls_plat_load1:(state + 3);
    ls_bit64 v1 = ls_plat_load1:(state + 7);
    ls_bit64 v2 = ls_plat_load1:(state + 11);
    ls_bit64 v3 = ls_plat_load1:(state + 15);
    ls_plat_store1:(state + 3), v:v3;
    ls_plat_store1:(state + 7), v:v0;
    ls_plat_store1:(state + 11), v:v1;
    ls_plat_store1:(state + 15), v:v2;
    return 0;
}

// ------------------------------------------------------------
// MixColumns
// ------------------------------------------------------------
open ls_bit64 ls_aes_mix_columns:(ls_bit64)state{
    ls_bit64 c = 0;
    loop (; c < 4 ; ; ;) {
        ls_bit64 o = c * 4;
        ls_bit64 s0 = ls_plat_load1:(state + o);
        ls_bit64 s1 = ls_plat_load1:(state + o + 1);
        ls_bit64 s2 = ls_plat_load1:(state + o + 2);
        ls_bit64 s3 = ls_plat_load1:(state + o + 3);
        // gmul via x2 = (x<<1) ^ (0x1b if high bit)
        ls_bit64 h0 = (s0 >> 7) & 1;
        ls_bit64 h1 = (s1 >> 7) & 1;
        ls_bit64 h2 = (s2 >> 7) & 1;
        ls_bit64 h3 = (s3 >> 7) & 1;
        ls_bit64 d0 = ((s0 << 1) & 0xff) ^ (0x1b * h0);
        ls_bit64 d1 = ((s1 << 1) & 0xff) ^ (0x1b * h1);
        ls_bit64 d2 = ((s2 << 1) & 0xff) ^ (0x1b * h2);
        ls_bit64 d3 = ((s3 << 1) & 0xff) ^ (0x1b * h3);
        // r0 = 2 s0 ^ 3 s1 ^ s2 ^ s3 = d0 ^ (d1 ^ s1) ^ s2 ^ s3
        ls_bit64 r0 = d0 ^ d1 ^ s1 ^ s2 ^ s3;
        ls_bit64 r1 = s0 ^ d1 ^ d2 ^ s2 ^ s3;
        ls_bit64 r2 = s0 ^ s1 ^ d2 ^ d3 ^ s3;
        ls_bit64 r3 = d0 ^ s0 ^ s1 ^ s2 ^ d3;
        ls_plat_store1:(state + o), v:r0;
        ls_plat_store1:(state + o + 1), v:r1;
        ls_plat_store1:(state + o + 2), v:r2;
        ls_plat_store1:(state + o + 3), v:r3;
        c = c + 1;
    };
    return 0;
}

// ------------------------------------------------------------
// 逆变换：rsbox 展开到 tbl+256（256 字节）？不—— 之前 tbl = sbox[256] + 256 的 state 区。
// 方案调整：让 tbl 布局为
//   tbl+0..255    sbox
//   tbl+256..511  rsbox
//   tbl+512..527  state 临时区
//   （去掉「tbl+256 做 state」的旧用法 → 见下方使用的 state 区改到 tbl+512）
// 为了不改太多代码，ls_aes_encrypt_block 里 state 改到 tbl+512。
// ------------------------------------------------------------
open ls_bit64 ls_aes_rsbox_expand:(ls_bit64)tbl{
    ls_bit64 k = 0;
    loop (; k < 32 ; ; ;) {
        ls_bit64 word = ls_aes_rsbox_word:k;
        ls_bit64 j = 0;
        loop (; j < 8 ; ; ;) {
            ls_bit64 b = (word >> (j * 8)) & 255;
            ls_plat_store1:(tbl + 256 + k * 8 + j), v:b;
            j = j + 1;
        };
        k = k + 1;
    };
    return 0;
}

// 逆 SubBytes（读 tbl+256）
open ls_bit64 ls_aes_inv_sub_bytes:(ls_bit64)state, tbl:(ls_bit64)tbl{
    ls_bit64 i = 0;
    loop (; i < 16 ; ; ;) {
        ls_bit64 v = ls_plat_load1:(state + i);
        ls_bit64 rb = ls_plat_load1:(tbl + 256 + v);
        ls_plat_store1:(state + i), v:rb;
        i = i + 1;
    };
    return 0;
}

// 逆 ShiftRows（右移）
open ls_bit64 ls_aes_inv_shift_rows:(ls_bit64)state{
    // 行1 右移1 → state[1]←state[13], state[5]←state[1], state[9]←state[5], state[13]←state[9]
    ls_bit64 t0 = ls_plat_load1:(state + 1);
    ls_bit64 t1 = ls_plat_load1:(state + 5);
    ls_bit64 t2 = ls_plat_load1:(state + 9);
    ls_bit64 t3 = ls_plat_load1:(state + 13);
    ls_plat_store1:(state + 1), v:t3;
    ls_plat_store1:(state + 5), v:t0;
    ls_plat_store1:(state + 9), v:t1;
    ls_plat_store1:(state + 13), v:t2;
    // 行2 右移 2 = 左移 2（同）
    ls_bit64 u0 = ls_plat_load1:(state + 2);
    ls_bit64 u1 = ls_plat_load1:(state + 6);
    ls_bit64 u2 = ls_plat_load1:(state + 10);
    ls_bit64 u3 = ls_plat_load1:(state + 14);
    ls_plat_store1:(state + 2), v:u2;
    ls_plat_store1:(state + 6), v:u3;
    ls_plat_store1:(state + 10), v:u0;
    ls_plat_store1:(state + 14), v:u1;
    // 行3 右移 3 = 左移 1 → state[3]←state[7], state[7]←state[11], state[11]←state[15], state[15]←state[3]
    ls_bit64 v0 = ls_plat_load1:(state + 3);
    ls_bit64 v1 = ls_plat_load1:(state + 7);
    ls_bit64 v2 = ls_plat_load1:(state + 11);
    ls_bit64 v3 = ls_plat_load1:(state + 15);
    ls_plat_store1:(state + 3), v:v1;
    ls_plat_store1:(state + 7), v:v2;
    ls_plat_store1:(state + 11), v:v3;
    ls_plat_store1:(state + 15), v:v0;
    return 0;
}

// 逆 MixColumns：s = 0e,0b,0d,09 矩阵
open ls_bit64 ls_aes_inv_mix_columns:(ls_bit64)state{
    ls_bit64 c14 = 14;
    ls_bit64 c11 = 11;
    ls_bit64 c13 = 13;
    ls_bit64 c9 = 9;
    ls_bit64 c = 0;
    loop (; c < 4 ; ; ;) {
        ls_bit64 o = c * 4;
        ls_bit64 s0 = ls_plat_load1:(state + o);
        ls_bit64 s1 = ls_plat_load1:(state + o + 1);
        ls_bit64 s2 = ls_plat_load1:(state + o + 2);
        ls_bit64 s3 = ls_plat_load1:(state + o + 3);
        ls_bit64 g0 = ls_aes_gmul:s0, b:c14;
        ls_bit64 g1 = ls_aes_gmul:s1, b:c11;
        ls_bit64 g2 = ls_aes_gmul:s2, b:c13;
        ls_bit64 g3 = ls_aes_gmul:s3, b:c9;
        ls_bit64 n0 = g0 ^ g1 ^ g2 ^ g3;
        ls_bit64 h0 = ls_aes_gmul:s0, b:c9;
        ls_bit64 h1 = ls_aes_gmul:s1, b:c14;
        ls_bit64 h2 = ls_aes_gmul:s2, b:c11;
        ls_bit64 h3 = ls_aes_gmul:s3, b:c13;
        ls_bit64 n1 = h0 ^ h1 ^ h2 ^ h3;
        ls_bit64 k0 = ls_aes_gmul:s0, b:c13;
        ls_bit64 k1 = ls_aes_gmul:s1, b:c9;
        ls_bit64 k2 = ls_aes_gmul:s2, b:c14;
        ls_bit64 k3 = ls_aes_gmul:s3, b:c11;
        ls_bit64 n2 = k0 ^ k1 ^ k2 ^ k3;
        ls_bit64 m0 = ls_aes_gmul:s0, b:c11;
        ls_bit64 m1 = ls_aes_gmul:s1, b:c13;
        ls_bit64 m2 = ls_aes_gmul:s2, b:c9;
        ls_bit64 m3 = ls_aes_gmul:s3, b:c14;
        ls_bit64 n3 = m0 ^ m1 ^ m2 ^ m3;
        ls_plat_store1:(state + o), v:n0;
        ls_plat_store1:(state + o + 1), v:n1;
        ls_plat_store1:(state + o + 2), v:n2;
        ls_plat_store1:(state + o + 3), v:n3;
        c = c + 1;
    };
    return 0;
}

// 解密一块
open ls_bit64 ls_aes_decrypt_block:(ls_bit64)ctx, inp:(ls_bit64)inp, outp:(ls_bit64)outp, tbl:(ls_bit64)tbl{
    ls_bit64 state = tbl + 512;
    ls_bit64 i = 0;
    loop (; i < 16 ; ; ;) {
        ls_bit64 ib = ls_plat_load1:(inp + i);
        ls_plat_store1:(state + i), v:ib;
        i = i + 1;
    };
    ls_aes_add_round_key:state, rk:(ctx + 10 * 16);
    ls_bit64 r = 9;
    // 用递增循环：从 9 到 1
    ls_bit64 cnt = 0;
    loop (; cnt < 9 ; ; ;) {
        ls_aes_inv_shift_rows:state;
        ls_aes_inv_sub_bytes:state, tbl:tbl;
        ls_aes_add_round_key:state, rk:(ctx + r * 16);
        ls_aes_inv_mix_columns:state;
        r = r - 1;
        cnt = cnt + 1;
    };
    ls_aes_inv_shift_rows:state;
    ls_aes_inv_sub_bytes:state, tbl:tbl;
    ls_aes_add_round_key:state, rk:(ctx + 0);
    i = 0;
    loop (; i < 16 ; ; ;) {
        ls_bit64 ob = ls_plat_load1:(state + i);
        ls_plat_store1:(outp + i), v:ob;
        i = i + 1;
    };
    return 0;
}
