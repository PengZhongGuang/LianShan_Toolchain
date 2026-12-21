// =====================================================================
// libs/lss_prelude.ls —— 脚本预置函数集（prelude）
//
// LSS 生成的包装文件会 `import lss_prelude;`，于是任何 *.lss 脚本里都能
// 直接调用下列函数，无需自己声明。脚本 = 脱皮的连山函数体，这里就是它
// 默认可见的「工具箱」。
//
// 分两类：
//   1) 原样重导基础库/平台库的能力（ls_open/read/write/close/exit/...）
//   2) 脚本友好的封装（pln / out / outln / slurp / spit / args ...
//      —— 名字短，语义直白）
//
// ★ 注意连山铁律：形参只读；函数内变量名全局唯一；绑定式实参不能嵌套调用；
//   字符串字面量不能直接当整数（要逐字节用 ls_plat_load1）。
// =====================================================================
module lss_prelude;

// ---- 基础库 / 平台库 extern 契约（脚本可直接调用）----
extern ls_bit64 ls_arena_init:(ls_bit64)n;
extern ls_bit64 ls_alloc_p:(ls_bit64)n;
extern ls_bit64 ls_alloc:(ls_bit64)n;
extern ls_bit64 ls_plat_load1:(ls_bit64)p;
extern ls_bit64 ls_plat_store1:(ls_bit64)p,v:(ls_bit64)v;
extern ls_bit64 ls_plat_store64:(ls_bit64)p,v:(ls_bit64)v;
extern ls_bit64 ls_open:(ls_bit64)path,flags:(ls_bit64)flags,mode:(ls_bit64)mode;
extern ls_bit64 ls_read:(ls_bit64)fd,buf:(ls_bit64)buf,len:(ls_bit64)len;
extern ls_bit64 ls_write:(ls_bit64)fd,buf:(ls_bit64)buf,len:(ls_bit64)len;
extern ls_bit64 ls_close:(ls_bit64)fd;
extern ls_bit64 ls_lseek:(ls_bit64)fd,off:(ls_bit64)off,whence:(ls_bit64)whence;
extern ls_bit64 ls_exit:(ls_bit64)code;
extern ls_bit64 ls_argv_at:(ls_bit64)argv,i:(ls_bit64)i;
extern ls_bit64 ls_strlen:(ls_bit64)s;
extern ls_bit64 ls_strcmp:(ls_bit64)a,b:(ls_bit64)b;
extern ls_bit64 ls_memcpy:(ls_bit64)dst,src:(ls_bit64)src,n:(ls_bit64)n;
extern ls_bit64 ls_memset:(ls_bit64)dst,c:(ls_bit64)c,n:(ls_bit64)n;
extern ls_bit64 ls_print_str:(ls_bit64)buf,len:(ls_bit64)len;
extern ls_bit64 ls_print_int:(ls_bit64)x;
extern ls_bit64 ls_print_uint:(ls_bit64)x;
extern ls_bit64 ls_print_hex:(ls_bit64)x;
extern ls_bit64 ls_print_ln:();
extern ls_bit64 ls_plat_i64_to_dec:(ls_bit64)buf,x:(ls_bit64)x;

// ---- 基础库 2026-12-16 新版新增能力（脚本可直接调用）----
extern ls_bit64 ls_strcat:(ls_bit64)a,b:(ls_bit64)b;
extern ls_bit64 ls_strdup:(ls_bit64)s;
extern ls_bit64 ls_strndup:(ls_bit64)s,cap:(ls_bit64)cap;
extern ls_bit64 ls_strchr:(ls_bit64)s,c:(ls_bit64)c;
extern ls_bit64 ls_strstr:(ls_bit64)hay,needle:(ls_bit64)needle;
extern ls_bit64 ls_char_at:(ls_bit64)s,i:(ls_bit64)i;
extern ls_bit64 ls_memmove:(ls_bit64)dst,src:(ls_bit64)src,n:(ls_bit64)n;
extern ls_bit64 ls_bzero:(ls_bit64)p,n:(ls_bit64)n;
extern ls_bit64 ls_memcmp:(ls_bit64)a,b:(ls_bit64)b,n:(ls_bit64)n;
extern ls_bit64 ls_mem_is_zero:(ls_bit64)p,n:(ls_bit64)n;
extern ls_bit64 ls_realloc:(ls_bit64)p,n:(ls_bit64)n;
extern ls_bit64 ls_dup:(ls_bit64)fd;
extern ls_bit64 ls_dup2:(ls_bit64)oldfd,newfd:(ls_bit64)newfd;

// ------------------------------------------------------------
// 字符串工具（NUL 结尾 C 字符串）
// ------------------------------------------------------------

// 求 C 字符串长度（到 0 字节）
open ls_bit64 slen:(ls_bit64)s{
    ls_bit64 i = 0;
    loop (;1;;;) {
        ls_bit64 c = ls_plat_load1:(s + i);
        or (c == 0) { loopStop; };
        i = i + 1;
    };
    return i;
}

// 字符串相等（逐字节，NUL 结尾）：返回 1 相等 / 0 不等
open ls_bit64 seq:(ls_bit64)a,b:(ls_bit64)b{
    ls_bit64 i = 0;
    loop (;1;;;) {
        ls_bit64 ca = ls_plat_load1:(a + i);
        ls_bit64 cb = ls_plat_load1:(b + i);
        or (ca != cb) { return 0; };
        or (ca == 0) { return 1; };
        i = i + 1;
    };
    return 1;
}

// ------------------------------------------------------------
// 输出（脚本友好）
// ------------------------------------------------------------

// 打印 C 字符串（不带换行）
open ls_bit64 out:(ls_bit64)s{
    ls_bit64 n = slen:s;
    return ls_print_str:s,len:n;
}

// 打印 C 字符串 + 换行
open ls_bit64 outln:(ls_bit64)s{
    out:s;
    ls_print_ln:;
    return 0;
}

// 打印整数 + 换行（脚本用 pln:42;）
open ls_bit64 pln:(ls_bit64)x{
    ls_print_int:x;
    ls_print_ln:;
    return 0;
}

// 打印整数（不带换行）
open ls_bit64 pint:(ls_bit64)x{
    return ls_print_int:x;
}

// ------------------------------------------------------------
// 文件读写（把整个文件读进 arena 分配的缓冲，返回缓冲指针）
//   slurp(path) → { 指针 }   失败返回 0
//   buf 里是原始字节，末尾补 0 方便当 C 字符串用
// ------------------------------------------------------------
open ls_bit64 slurp:(ls_bit64)path,outbuf:(ls_bit64)outbuf{
    ls_bit64 fd = ls_open:path,flags:0,mode:0;
    or (fd < 0) { return 0 - 1; };
    ls_bit64 cap = 1048576;                 // 1MB
    ls_bit64 capp = cap + 8;
    ls_bit64 buf = ls_alloc_p:capp;
    ls_bit64 total = 0;
    loop (;1;;;) {
        ls_bit64 r = ls_read:fd,buf:(buf + total),len:(cap - total);
        or (r <= 0) { loopStop; };
        total = total + r;
        or (total >= cap) { loopStop; };
    };
    ls_close:fd;
    ls_plat_store1:(buf + total),v:0;
    // 把结果回写给调用方（outbuf 是 1 元素指针数组）
    ls_plat_store64:outbuf,v:total;
    return buf;
}

// 把一段字节写入文件（覆盖）：spit(path, ptr, len) → 0 成功 / -1 失败
open ls_bit64 spit:(ls_bit64)path,p:(ls_bit64)p,n:(ls_bit64)n{
    ls_bit64 fd = ls_open:path,flags:1537,mode:420;   // O_WRONLY|O_CREAT|O_TRUNC
    or (fd < 0) { return 0 - 1; };
    ls_write:fd,buf:p,len:n;
    ls_close:fd;
    return 0;
}

// 把整数写进一个 NUL 结尾缓冲，返回新长度（缓冲需 ≥24 字节）
open ls_bit64 itos:(ls_bit64)buf,x:(ls_bit64)x{
    return ls_plat_i64_to_dec:buf,x:x;
}

// ------------------------------------------------------------
// S9：常用工具函数（字符串拼接 / 转整数 / 环境变量 / exit）
// ------------------------------------------------------------

// 字符串拼接（返回新 C 字符串，arena 分配）
open ls_bit64 scat:(ls_bit64)a,b:(ls_bit64)b{
    ls_bit64 la = slen:a;
    ls_bit64 lb = slen:b;
    ls_bit64 p = ls_alloc_p:(la + lb + 1);
    ls_memcpy:p,src:a,n:la;
    ls_memcpy:(p + la),src:b,n:lb;
    ls_plat_store1:(p + la + lb),v:0;
    return p;
}

// 字符串转整数（可选负号；遇非数字停）
open ls_bit64 atoi:(ls_bit64)s{
    ls_bit64 i = 0;
    ls_bit64 neg = 0;
    ls_bit64 c0 = ls_plat_load1:s;
    or (c0 == 45) { neg = 1; i = 1; };
    ls_bit64 v = 0;
    loop (;1;;;) {
        ls_bit64 c = ls_plat_load1:(s + i);
        or (c < 48) { loopStop; };
        or (c > 57) { loopStop; };
        v = v * 10 + (c - 48);
        i = i + 1;
    };
    or (neg == 1) { return 0 - v; };
    return v;
}

// 读环境变量（无则返回 0）
//   2026-12-19：getenv 去 libc 依赖 → 走平台层 ls_plat_getenv
//   （前提：main 开头调过 ls_plat_envp_set）
extern ls_bit64 ls_plat_getenv:(ls_bit64)name;
extern ls_bit64 ls_plat_envp_set:(ls_bit64)envp;
open ls_bit64 env:(ls_bit64)name{
    return ls_plat_getenv:name;
}

// 退出（封装）
open ls_bit64 quit:(ls_bit64)code{
    return ls_exit:code;
}

// 报错并退出（打 stderr + 退出）
open ls_bit64 die:(ls_bit64)msg{
    outln:msg;
    return ls_exit:1;
}
