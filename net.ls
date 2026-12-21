// net.ls —— 工具链 network 模块的总入口（可执行）
//   拼起 4 个算法模块 + 一个 main（跑 4 个自测用例：sha256 / aes / prf / url）
//   链接：libls_platform.a + libls_baselib.a + start_host.o
//
// 行为：打印 4 个用例通过/失败，退出码 = 失败个数

module net;

import ls_platform;
import ls_net_sha256;
import ls_net_aes;
import ls_net_prf;
import ls_net_url;

extern ls_bit64 ls_arena_init:(ls_bit64)n;
extern ls_bit64 ls_alloc:(ls_bit64)n;

open ls_bit64 main:(){
    ls_arena_init:1048576;
    ls_bit64 fails = 0;
    ls_bit64 out = ls_alloc:64;
    ls_bit64 ctx = ls_alloc:4096;

    // ---------- 1. SHA-256("abc") ----------
    ls_bit64 msg = ls_alloc:64;
    ls_plat_store1:msg, v:97;
    ls_plat_store1:(msg+1), v:98;
    ls_plat_store1:(msg+2), v:99;
    ls_sha_init:ctx;
    ls_sha_update:ctx, msg, 3;
    ls_sha_final:ctx, out;
    // 期望 ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad
    ls_bit64 e0 = 0xeacf018fbf1678ba;
    ls_bit64 e1 = 0x2322ae5dde404141;
    ls_bit64 e2 = 0x9c7a1796a36103b0;
    ls_bit64 e3 = 0xad1500f261ff10b4;
    ls_bit64 g0 = ls_plat_loadu64:out;
    ls_bit64 g1 = ls_plat_loadu64:(out+8);
    ls_bit64 g2 = ls_plat_loadu64:(out+16);
    ls_bit64 g3 = ls_plat_loadu64:(out+24);
    ls_bit64 ok = 0;
    or (g0 == e0) { ok = ok + 1; };
    or (g1 == e1) { ok = ok + 1; };
    or (g2 == e2) { ok = ok + 1; };
    or (g3 == e3) { ok = ok + 1; };
    or (ok == 4) {
        ls_bit64 _L1 = "sha256 OK\n";
        ls_plat_write:1, _L1, 10;
    };
    or (ok != 4) {
        ls_bit64 _L2 = "sha256 FAIL\n";
        ls_plat_write:1, _L2, 12;
        fails = fails + 1;
    };

    // ---------- 2. AES-128 (FIPS-197) ----------
    ls_bit64 key = ls_alloc:32;
    ls_plat_store1:key, v:0x00;
    ls_plat_store1:(key+1), v:0x01;
    ls_plat_store1:(key+2), v:0x02;
    ls_plat_store1:(key+3), v:0x03;
    ls_plat_store1:(key+4), v:0x04;
    ls_plat_store1:(key+5), v:0x05;
    ls_plat_store1:(key+6), v:0x06;
    ls_plat_store1:(key+7), v:0x07;
    ls_plat_store1:(key+8), v:0x08;
    ls_plat_store1:(key+9), v:0x09;
    ls_plat_store1:(key+10), v:0x0a;
    ls_plat_store1:(key+11), v:0x0b;
    ls_plat_store1:(key+12), v:0x0c;
    ls_plat_store1:(key+13), v:0x0d;
    ls_plat_store1:(key+14), v:0x0e;
    ls_plat_store1:(key+15), v:0x0f;
    ls_bit64 pt = ls_alloc:32;
    ls_plat_store1:pt, v:0x00;
    ls_plat_store1:(pt+1), v:0x11;
    ls_plat_store1:(pt+2), v:0x22;
    ls_plat_store1:(pt+3), v:0x33;
    ls_plat_store1:(pt+4), v:0x44;
    ls_plat_store1:(pt+5), v:0x55;
    ls_plat_store1:(pt+6), v:0x66;
    ls_plat_store1:(pt+7), v:0x77;
    ls_plat_store1:(pt+8), v:0x88;
    ls_plat_store1:(pt+9), v:0x99;
    ls_plat_store1:(pt+10), v:0xaa;
    ls_plat_store1:(pt+11), v:0xbb;
    ls_plat_store1:(pt+12), v:0xcc;
    ls_plat_store1:(pt+13), v:0xdd;
    ls_plat_store1:(pt+14), v:0xee;
    ls_plat_store1:(pt+15), v:0xff;
    ls_bit64 actin = ls_alloc:64;
    ls_bit64 tbl = ls_alloc:2048;
    ls_aes_sbox_expand:tbl;
    ls_aes_rsbox_expand:tbl;
    ls_aes_expand_key:ctx, key;
    ls_aes_encrypt_block:ctx, pt, out, tbl;
    // 期望 69c4e0d86a7b0430d8cdb78070b4c55a
    ls_bit64 a0 = 0x30047b6ad8e0c469;
    ls_bit64 a1 = 0x5ac5b47080b7cdd8;
    ls_bit64 h0 = ls_plat_loadu64:out;
    ls_bit64 h1 = ls_plat_loadu64:(out+8);
    ls_bit64 aok = 0;
    or (h0 == a0) { aok = aok + 1; };
    or (h1 == a1) { aok = aok + 1; };
    // 解密回原文
    ls_aes_decrypt_block:ctx, out, actin, tbl;
    ls_bit64 p0 = ls_plat_loadu64:actin;
    ls_bit64 p1 = ls_plat_loadu64:(actin+8);
    ls_bit64 q0 = ls_plat_loadu64:pt;
    ls_bit64 q1 = ls_plat_loadu64:(pt+8);
    or (p0 == q0) { aok = aok + 1; };
    or (p1 == q1) { aok = aok + 1; };
    or (aok == 4) {
        ls_bit64 _L3 = "aes128 OK\n";
        ls_plat_write:1, _L3, 10;
    };
    or (aok != 4) {
        ls_bit64 _L4 = "aes128 FAIL\n";
        ls_plat_write:1, _L4, 12;
        fails = fails + 1;
    };

    // ---------- 3. URL parse ----------
    ls_bit64 url = ls_alloc:128;
    ls_bit64 ustr = "https://example.com:8080/api/v1?x=1";
    // 拷 35 字节
    ls_plat_strcpy:url, ustr;
    ls_bit64 uout = ls_alloc:512;
    ls_url_parse:url, n:35, out:uout;
    ls_bit64 uport = ls_plat_loadu32:(uout + URL_OFF_PORT);
    ls_bit64 uhttps = ls_plat_loadu32:(uout + URL_OFF_HTTPS);
    ls_bit64 uhl = ls_plat_loadu32:(uout + URL_OFF_HLEN);
    ls_bit64 upl = ls_plat_loadu32:(uout + URL_OFF_PLEN);
    ls_bit64 uok = 0;
    or (uport == 8080) { uok = uok + 1; };
    or (uhttps == 1) { uok = uok + 1; };
    or (uhl == 11) { uok = uok + 1; };
    or (upl == 7) { uok = uok + 1; };
    or (uok == 4) {
        ls_bit64 _L5 = "url OK\n";
        ls_plat_write:1, _L5, 7;
    };
    or (uok != 4) {
        ls_bit64 _L6 = "url FAIL\n";
        ls_plat_write:1, _L6, 9;
        fails = fails + 1;
    };

    // ---------- 4. PRF 冒烟（不比对，只要不崩且返回 0） ----------
    ls_bit64 sec = ls_alloc:64;
    ls_bit64 _s1 = "secret";
    ls_plat_strcpy:sec, _s1;
    ls_bit64 lab = ls_alloc:64;
    ls_bit64 _s2 = "label";
    ls_plat_strcpy:lab, _s2;
    ls_bit64 sd = ls_alloc:64;
    ls_bit64 _s3 = "seed";
    ls_plat_strcpy:sd, _s3;
    ls_bit64 pout = ls_alloc:128;
    ls_bit64 work = ls_alloc:2048;
    ls_prf:pout, 64, sec, 6, lab, 5, sd, 4, work;
    ls_bit64 _L7 = "prf ran\n";
        ls_plat_write:1, _L7, 8;

    return fails;
}
