// ls_net_prf.ls
// TLS 1.2 PRF（基于 HMAC-SHA256，RFC 5246 §5）
//
//    P_hash(secret, seed) = HMAC(secret, A(1) || seed)
//                         || HMAC(secret, A(2) || seed) || ...
//    A(0) = seed
//    A(i) = HMAC(secret, A(i-1))
//    PRF(secret, label, seed) = P_hash(secret, label || seed)
//
// 旧 QHTPRF.c 是假的（SHA256(secret+label+seed)），这里按标准重写。
//
// 对外：
//    ls_prf(out, outlen, secret, slen, label, llen, seed, sdlen, dstlen, work, wl)
//    （用 work 作临时区；需要 512 字节左右：ctx 384 + A 32 + tmp 64）

module ls_net_prf;

import ls_platform;
import ls_net_sha256;

// ------------------------------------------------------------
// P_hash / PRF（TLS 1.2 用 SHA-256）
//   work 至少 1024 字节可用（内部会切成 ctx 区域、A 区、tmp 区）
// ------------------------------------------------------------
open ls_bit64 ls_prf:(ls_bit64)out, olen:(ls_bit64)olen, secret:(ls_bit64)secret, slen:(ls_bit64)slen, label:(ls_bit64)label, llen:(ls_bit64)llen, seed:(ls_bit64)seed, sdlen:(ls_bit64)sdlen, work:(ls_bit64)work{
    ls_bit64 actx = work;
    ls_bit64 a = work + 384;
    ls_bit64 tbuf = work + 416;
    ls_bit64 pout = work + 480;
    ls_bit64 lseed = work + 512;
    ls_bit64 i = 0;
    ls_bit64 j = 0;
    ls_bit64 lseed_len = llen + sdlen;
    ls_bit64 written = 0;
    ls_bit64 remain = 0;
    ls_bit64 cnt = 0;
    // lseed = label || seed
    loop (; i < llen ; ; ;) {
        ls_bit64 lb = ls_plat_load1:(label + i);
        ls_plat_store1:(lseed + i), v:lb;
        i = i + 1;
    };
    loop (; j < sdlen ; ; ;) {
        ls_bit64 sb = ls_plat_load1:(seed + j);
        ls_plat_store1:(lseed + llen + j), v:sb;
        j = j + 1;
    };
    // A(1) = HMAC(secret, label||seed)
    ls_hmac_sha256:secret, klen:slen, data:lseed, dlen:lseed_len, out:a, ctx:actx;
    loop (; written < olen ; ; ;) {
        i = 0;
        loop (; i < 32 ; ; ;) {
            ls_bit64 ab = ls_plat_load1:(a + i);
            ls_plat_store1:(tbuf + i), v:ab;
            i = i + 1;
        };
        j = 0;
        loop (; j < lseed_len ; ; ;) {
            ls_bit64 sb2 = ls_plat_load1:(lseed + j);
            ls_plat_store1:(tbuf + 32 + j), v:sb2;
            j = j + 1;
        };
        ls_hmac_sha256:secret, klen:slen, data:tbuf, dlen:(32 + lseed_len), out:pout, ctx:actx;
        remain = olen - written;
        cnt = remain;
        or (cnt > 32) { cnt = 32; };
        i = 0;
        loop (; i < cnt ; ; ;) {
            ls_bit64 pb = ls_plat_load1:(pout + i);
            ls_plat_store1:(out + written + i), v:pb;
            i = i + 1;
        };
        written = written + cnt;
        ls_hmac_sha256:secret, klen:slen, data:a, dlen:32, out:pout, ctx:actx;
        i = 0;
        loop (; i < 32 ; ; ;) {
            ls_bit64 pb2 = ls_plat_load1:(pout + i);
            ls_plat_store1:(a + i), v:pb2;
            i = i + 1;
        };
    };
    return 0;
}
