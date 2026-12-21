// ls_net_url.ls
// URL 解析（连山版，对照旧 QHTTCP.c 的 ai_parse_url 语义）
//
// 输入：url((ls_bit64)指针, (ls_bit64)长度)
// 输出：out = 由调用方给的 arena 缓冲（至少 512 字节），布局：
//   out + 0     u64  port      （默认 80）
//   out + 8     u64  is_https  （0/1）
//   out + 16    u64  host_len  （不含终止符）
//   out + 24    u64  path_len  （含前面 '/'，不含 ?）
//   out + 32    char host[128]   （以 \0 结尾）
//   out + 160   char path[256]   （以 \0 结尾）
//
// 支持的写法：
//   http://host
//   http://host:port/path
//   https://host/path?q=1
//   host:port/path        （无 scheme，当作 http）
//   host/path
//   默认端口：http 80, https 443   （若写了 :port 则用它）
//
// 返回值：0 成功，<0 错误（-1 输入非法）

module ls_net_url;

import ls_platform;

open const ls_bit64 URL_OFF_PORT    = 0;
open const ls_bit64 URL_OFF_HTTPS   = 8;
open const ls_bit64 URL_OFF_HLEN    = 16;
open const ls_bit64 URL_OFF_PLEN    = 24;
open const ls_bit64 URL_OFF_HOST    = 32;
open const ls_bit64 URL_OFF_PATH    = 160;

// 判断前缀 s[0..n) 是否等于 prefix[0..n)
open ls_bit64 ls_url_prefix:(ls_bit64)s, n:(ls_bit64)n, prefix:(ls_bit64)p, pn:(ls_bit64)pn{
    or (n < pn) { return 0; };
    ls_bit64 i = 0;
    loop (; i < pn ; ; ;) {
        ls_bit64 a = ls_plat_load1:(s + i);
        ls_bit64 b = ls_plat_load1:(p + i);
        or (a != b) { return 0; };
        i = i + 1;
    };
    return 1;
}

open ls_bit64 ls_url_parse:(ls_bit64)url, n:(ls_bit64)n, out:(ls_bit64)out{
    ls_bit64 pos = 0;
    ls_bit64 i = 0;
    ls_bit64 j = 0;
    ls_bit64 k = 0;
    ls_bit64 ch = 0;
    ls_bit64 pn_http = 7;
    ls_bit64 pn_https = 8;
    ls_bit64 ok_https = 0;
    ls_bit64 ok_http = 0;
    ls_bit64 c0 = 0;
    ls_bit64 c1 = 0;
    ls_bit64 c2 = 0;
    ls_bit64 c3 = 0;
    ls_bit64 c4 = 0;
    ls_bit64 c5 = 0;
    ls_bit64 c6 = 0;
    ls_bit64 c7 = 0;
    ls_bit64 host_start = 0;
    ls_bit64 colon = 0-1;
    ls_bit64 slash = 0-1;
    ls_bit64 host_end = 0;
    ls_bit64 hlen = 0;
    ls_bit64 plen = 0;
    ls_bit64 pend = 0;
    ls_bit64 pv = 0;
    ls_bit64 hb0 = 0x68;
    ls_bit64 hb1 = 0x74;
    ls_bit64 hb2 = 0x74;
    ls_bit64 hb3 = 0x70;
    ls_bit64 hb4 = 0x73;
    ls_bit64 hb5 = 0x3a;
    ls_bit64 hb6 = 0x2f;

    ls_plat_store1:(out + URL_OFF_HOST), v:0;
    ls_plat_store1:(out + URL_OFF_PATH), v:0;
    ls_plat_storeu32:(out + URL_OFF_HLEN), v:0;
    ls_plat_storeu32:(out + URL_OFF_PLEN), v:0;
    ls_plat_storeu32:(out + URL_OFF_HTTPS), v:0;
    ls_plat_storeu32:(out + URL_OFF_PORT), v:80;

    or (n >= pn_https) {
        c0 = ls_plat_load1:url;
        c1 = ls_plat_load1:(url + 1);
        c2 = ls_plat_load1:(url + 2);
        c3 = ls_plat_load1:(url + 3);
        c4 = ls_plat_load1:(url + 4);
        c5 = ls_plat_load1:(url + 5);
        c6 = ls_plat_load1:(url + 6);
        c7 = ls_plat_load1:(url + 7);
        or (c0 == hb0) {
            or (c1 == hb1) {
                or (c2 == hb2) {
                    or (c3 == hb3) {
                        or (c4 == hb4) {
                            or (c5 == hb5) {
                                or (c6 == hb6) {
                                    or (c7 == hb6) {
                                        ok_https = 1;
                                    };
                                };
                            };
                        };
                    };
                };
            };
        };
    };
    or (ok_https == 1) {
        pos = pn_https;
        ls_plat_storeu32:(out + URL_OFF_HTTPS), v:1;
        ls_plat_storeu32:(out + URL_OFF_PORT), v:443;
    };
    or (ok_https == 0) {
        or (n >= pn_http) {
            c0 = ls_plat_load1:url;
            c1 = ls_plat_load1:(url + 1);
            c2 = ls_plat_load1:(url + 2);
            c3 = ls_plat_load1:(url + 3);
            c4 = ls_plat_load1:(url + 4);
            c5 = ls_plat_load1:(url + 5);
            c6 = ls_plat_load1:(url + 6);
            or (c0 == hb0) {
                or (c1 == hb1) {
                    or (c2 == hb2) {
                        or (c3 == hb3) {
                            or (c4 == hb5) {
                                or (c5 == hb6) {
                                    or (c6 == hb6) {
                                        ok_http = 1;
                                    };
                                };
                            };
                        };
                    };
                };
            };
        };
        or (ok_http == 1) {
            pos = pn_http;
        };
    };

    host_start = pos;
    i = pos;
    loop (; i < n ; ; ;) {
        ch = ls_plat_load1:(url + i);
        or (ch == 0x3a) {
            or (colon == 0-1) { colon = i; };
        };
        or (ch == 0x2f) {
            or (slash == 0-1) { slash = i; };
        };
        i = i + 1;
    };
    host_end = n;
    or (slash != 0-1) { host_end = slash; };
    or (colon != 0-1) {
        or (colon < host_end) { host_end = colon; };
    };

    hlen = host_end - host_start;
    i = 0;
    loop (; i < hlen ; ; ;) {
        ch = ls_plat_load1:(url + host_start + i);
        ls_plat_store1:(out + URL_OFF_HOST + i), v:ch;
        i = i + 1;
    };
    ls_plat_store1:(out + URL_OFF_HOST + hlen), v:0;
    ls_plat_storeu32:(out + URL_OFF_HLEN), v:hlen;

    or (colon != 0-1) {
        or (colon < n) {
            j = colon + 1;
            pv = 0;
            loop (; j < n ; ; ;) {
                ch = ls_plat_load1:(url + j);
                or (ch >= 0x30) {
                    or (ch <= 0x39) {
                        pv = pv * 10 + (ch - 0x30);
                    };
                };
                or (ch == 0x2f) {
                    j = n;
                };
                j = j + 1;
            };
            or (pv > 0) {
                ls_plat_storeu32:(out + URL_OFF_PORT), v:pv;
            };
        };
    };

    or (slash != 0-1) {
        pend = n;
        k = slash;
        loop (; k < n ; ; ;) {
            ch = ls_plat_load1:(url + k);
            or (ch == 0x3f) {
                or (pend == n) { pend = k; };
            };
            k = k + 1;
        };
        plen = pend - slash;
        i = 0;
        loop (; i < plen ; ; ;) {
            ch = ls_plat_load1:(url + slash + i);
            ls_plat_store1:(out + URL_OFF_PATH + i), v:ch;
            i = i + 1;
        };
        ls_plat_store1:(out + URL_OFF_PATH + plen), v:0;
        ls_plat_storeu32:(out + URL_OFF_PLEN), v:plen;
    };
    or (slash == 0-1) {
        ls_plat_store1:(out + URL_OFF_PATH), v:0x2f;
        ls_plat_store1:(out + URL_OFF_PATH + 1), v:0;
        ls_plat_storeu32:(out + URL_OFF_PLEN), v:1;
    };

    return 0;
}
