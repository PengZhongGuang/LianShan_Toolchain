// 从 src/module/ 挪来，手写契约
// src/platout_ls/ls_platform.ls
// 连山平台抽象层门面 —— **所有需要操作内存 / 系统调用的连山代码，都引入本文件**
//
// ============================================================
// 【引入方式】
// ============================================================
//     import ls_platform;
//
// 然后直接调 ls_plat_* 系列函数。
//
// ============================================================
// 【为什么要有这一层】
// ============================================================
//   1. 连山没有内联汇编、没有 syscall 语法、没有字节指针
//      → 只能靠 .s 桥接，桥接代码集中在这里
//   2. 连山只能按 8 字节字读写，按字节操作全靠这里包装
//   3. 平台差异（x86_64 / aarch64，macOS / Linux）收口在本层
//
// ============================================================
// 【文件分工】
// ============================================================
//   本文件（手写）              → 平台标识 + 接口契约（extern 声明）
//   ls_platform_x86_64_macos.ls → 实际实现（由 ls_function_generation 生成）
//
//   平台文件**不要手改**。缺功能就去补
//   src/platform/ls_function_generation.ls，然后 make platform-gen。
//
// ============================================================
// 【完整接口清单】
//
//   A. 内存操作
//      ls_plat_memcpy(dst, src, n)        -> dst   按字节
//      ls_plat_memmove(dst, src, n)       -> dst   支持重叠
//      ls_plat_memset(dst, c, n)          -> dst
//      ls_plat_memcmp(a, b, n)            -> <0/0/>0
//      ls_plat_bzero(p, n)                -> 0
//      ls_plat_get_byte(word, k)          -> 0..255   从 8 字节字取第 k 字节
//      ls_plat_put_byte(word, k, b)       -> new word 放第 k 字节
//      ls_plat_abort()                    -> 永不返回   进程 exit 134（v2.0）
//
//   B. 字节 / 字访问（连山只能读 8 字节字，这里是按字节的门）
//      ls_plat_load1(p)                   -> 0..255
//      ls_plat_store1(p, v)               -> 0
//      ls_plat_load64(p)                  -> u64
//      ls_plat_store64(p, v)              -> 0
//      ls_plat_loadu8(p)                  -> 0..255（load1 的对称别名）
//      ls_plat_storeu8(p, v)              -> 0
//      ls_plat_loadu16(p) / loadu32(p) / loadu64(p)   小端
//      ls_plat_storeu16(p, v) / storeu32(p, v) / storeu64(p, v)   小端
//
//   C. 位运算
//      ls_plat_popcount(x)                -> 1 的个数
//      ls_plat_clz(x)                     -> 前导零（x==0 -> 64）
//      ls_plat_ctz(x)                     -> 尾部零（x==0 -> 64）
//      ls_plat_rotl(x, k) / rotr(x, k)    -> 循环移位
//      ls_plat_bswap64(x)                 -> 字节序翻转
//
//   D. 字符串（按字节，不依赖 runtime/string.s）
//      ls_plat_strlen(s)                  -> 长度
//      ls_plat_strcmp(a, b)               -> <0/0/>0
//      ls_plat_strncmp(a, b, n)           -> <0/0/>0
//      ls_plat_strcpy(dst, src)           -> dst
//      ls_plat_strncpy(dst, src, n)       -> dst   （补 0）
//      ls_plat_strchr(s, c)               -> 位置 / 0
//
//   E. 整数格式化（纯计算，无 syscall）
//      ls_plat_u64_to_dec(buf, x)         -> 字节数（buf 需 >= 21）
//      ls_plat_i64_to_dec(buf, x)         -> 字节数（带负号）
//      ls_plat_u64_to_hex(buf, x)         -> 16  （定长小写）
//      ls_plat_u64_to_bin(buf, x)         -> 64  （定长）
//
//   F. syscall（通用入口，实现在 .s；nr 为 Darwin BSD 号）
//      ls_plat_syscall0(nr)
//      ls_plat_syscall1(nr, a1) ... syscall6(nr, a1..a6)   -> rax
//      返回 >= 0 成功；< 0 失败（-errno）
//
//   G. mmap 族（Arena 扩容 / 链接器的物理前提）
//      ls_plat_mmap(addr, len, prot, flags, fd, off)      -> addr / <0
//      ls_plat_munmap(addr, len)                          -> 0 / <0
//      ls_plat_mprotect(addr, len, prot)                  -> 0 / <0
//      常量：PLAT_PROT_READ/WRITE/EXEC
//            PLAT_MAP_PRIVATE/ANON/SHARED
//
//   H. 文件 IO 原语（链接器写 Mach-O 必需）
//      ls_plat_open(path, flags, mode)    -> fd / <0
//      ls_plat_read(fd, buf, n)           -> 字节数 / <0
//      ls_plat_write(fd, buf, n)          -> 字节数 / <0
//      ls_plat_close(fd)                  -> 0 / <0
//      ls_plat_lseek(fd, off, whence)     -> 新偏移 / <0
//      常量：PLAT_O_RDONLY/WRONLY/RDWR/CREAT/TRUNC/APPEND
//            PLAT_SEEK_SET/CUR/END
//
//   I. 对齐辅助（纯算术）
//      ls_plat_is_aligned(p, a)           -> 1 / 0
//      ls_plat_align_up(v, a)             -> 对齐后的值
//
// ============================================================
// 【注意】
// ============================================================
//   - 用 ls_alloc 之前必须 ls_arena_init(size)
//   - 连山字符串字面量不保证 \0 结尾，传长度时按 UTF-8 字节数算
//   - A~E 五族在 x86_64 macOS 上均已实测通过
//     （tests/platform/test_platform_full.ls，60+ 断言）
//   - F~I 四族为 S8.12 新增：syscall / mmap / 文件 IO / 对齐，
//     其中 syscall 本体必须走 .s（连山没有 syscall 语法），见
//     src/platform/ls_platform_syscall_x86_64_macos.s
//
// 当前平台标识：x86_64-macos

module ls_platform;

// ------------------------------------------------------------
// 平台标识（供上层判断 / 打印）
// ------------------------------------------------------------
open const ls_bit64 PLAT_ARCH_X86_64  = 1;
open const ls_bit64 PLAT_ARCH_AARCH64 = 2;
open const ls_bit64 PLAT_OS_MACOS     = 1;
open const ls_bit64 PLAT_OS_LINUX     = 2;

open const ls_bit64 LS_PLATFORM_ARCH = 1;     // PLAT_ARCH_X86_64
open const ls_bit64 LS_PLATFORM_OS   = 1;     // PLAT_OS_MACOS

// ------------------------------------------------------------
// 平台探测（实现在 src/platform/ls_probe.ls）
// ------------------------------------------------------------
extern ls_bit64 ls_plat_probe_all:();
extern ls_bit64 ls_plat_probe_syscall_bits:();
extern ls_bit64 ls_plat_probe_cpu_bits:();
extern ls_bit64 ls_plat_has_feature:(ls_bit64)bitn;

// ------------------------------------------------------------
// A. 内存操作
// ------------------------------------------------------------
extern ls_bit64 ls_plat_memcpy:(ls_bit64)dst, src:(ls_bit64)src, n:(ls_bit64)n;
extern ls_bit64 ls_plat_memmove:(ls_bit64)dst, src:(ls_bit64)src, n:(ls_bit64)n;
extern ls_bit64 ls_plat_memset:(ls_bit64)dst, c:(ls_bit64)c, n:(ls_bit64)n;
extern ls_bit64 ls_plat_memcmp:(ls_bit64)a, b:(ls_bit64)b, n:(ls_bit64)n;
extern ls_bit64 ls_plat_bzero:(ls_bit64)p, n:(ls_bit64)n;
extern ls_bit64 ls_plat_get_byte:(ls_bit64)word, k:(ls_bit64)k;
extern ls_bit64 ls_plat_put_byte:(ls_bit64)word, k:(ls_bit64)k, b:(ls_bit64)b;

// v2.0：进程 abort（失败路径用，等价 SIGABRT，exit 134，永不返回）
extern ls_bit64 ls_plat_abort:();

// ------------------------------------------------------------
// B. 字节 / 字访问
// ------------------------------------------------------------
extern ls_bit64 ls_plat_load1:(ls_bit64)p;
extern ls_bit64 ls_plat_store1:(ls_bit64)p, v:(ls_bit64)v;
extern ls_bit64 ls_plat_load64:(ls_bit64)p;
extern ls_bit64 ls_plat_store64:(ls_bit64)p, v:(ls_bit64)v;
extern ls_bit64 ls_plat_loadu8:(ls_bit64)p;
extern ls_bit64 ls_plat_loadu16:(ls_bit64)p;
extern ls_bit64 ls_plat_loadu32:(ls_bit64)p;
extern ls_bit64 ls_plat_loadu64:(ls_bit64)p;
extern ls_bit64 ls_plat_storeu8:(ls_bit64)p, v:(ls_bit64)v;
extern ls_bit64 ls_plat_storeu16:(ls_bit64)p, v:(ls_bit64)v;
extern ls_bit64 ls_plat_storeu32:(ls_bit64)p, v:(ls_bit64)v;
extern ls_bit64 ls_plat_storeu64:(ls_bit64)p, v:(ls_bit64)v;

// ------------------------------------------------------------
// C. 位运算
// ------------------------------------------------------------
extern ls_bit64 ls_plat_popcount:(ls_bit64)x;
extern ls_bit64 ls_plat_clz:(ls_bit64)x;
extern ls_bit64 ls_plat_ctz:(ls_bit64)x;
extern ls_bit64 ls_plat_rotl:(ls_bit64)x, k:(ls_bit64)k;
extern ls_bit64 ls_plat_rotr:(ls_bit64)x, k:(ls_bit64)k;
extern ls_bit64 ls_plat_bswap64:(ls_bit64)x;

// ------------------------------------------------------------
// D. 字符串
// ------------------------------------------------------------
extern ls_bit64 ls_plat_strlen:(ls_bit64)s;
extern ls_bit64 ls_plat_strcmp:(ls_bit64)a, b:(ls_bit64)b;
extern ls_bit64 ls_plat_strncmp:(ls_bit64)a, b:(ls_bit64)b, n:(ls_bit64)n;
extern ls_bit64 ls_plat_strcpy:(ls_bit64)dst, src:(ls_bit64)src;
extern ls_bit64 ls_plat_strncpy:(ls_bit64)dst, src:(ls_bit64)src, n:(ls_bit64)n;
extern ls_bit64 ls_plat_strchr:(ls_bit64)s, c:(ls_bit64)c;

// ------------------------------------------------------------
// E. 整数格式化
// ------------------------------------------------------------
extern ls_bit64 ls_plat_u64_to_dec:(ls_bit64)buf, x:(ls_bit64)x;
extern ls_bit64 ls_plat_i64_to_dec:(ls_bit64)buf, x:(ls_bit64)x;
extern ls_bit64 ls_plat_u64_to_hex:(ls_bit64)buf, x:(ls_bit64)x;
extern ls_bit64 ls_plat_u64_to_bin:(ls_bit64)buf, x:(ls_bit64)x;

// ------------------------------------------------------------
// F~I 四族的常量
//
// ⚠️ 生成产物里的 open const 跨模块不可见（连山限制），
// 所以常量在这里重新声明一份，值必须与生成器一致。
// ------------------------------------------------------------
// 内存保护位（mmap / mprotect 的 prot 参数）
open const ls_bit64 PLAT_PROT_NONE  = 0;
open const ls_bit64 PLAT_PROT_READ  = 1;
open const ls_bit64 PLAT_PROT_WRITE = 2;
open const ls_bit64 PLAT_PROT_EXEC  = 4;

// mmap 标志位
open const ls_bit64 PLAT_MAP_SHARED  = 1;
open const ls_bit64 PLAT_MAP_PRIVATE = 2;
open const ls_bit64 PLAT_MAP_ANON    = 4096;
open const ls_bit64 PLAT_MAP_FAILED  = 0 - 1;

// open 标志位
open const ls_bit64 PLAT_O_RDONLY = 0;
open const ls_bit64 PLAT_O_WRONLY = 1;
open const ls_bit64 PLAT_O_RDWR   = 2;
open const ls_bit64 PLAT_O_CREAT  = 512;
open const ls_bit64 PLAT_O_TRUNC  = 1024;
open const ls_bit64 PLAT_O_APPEND = 8;

// lseek whence
open const ls_bit64 PLAT_SEEK_SET = 0;
open const ls_bit64 PLAT_SEEK_CUR = 1;
open const ls_bit64 PLAT_SEEK_END = 2;

// ------------------------------------------------------------
// F. syscall
//
// 实现在 src/platform/ls_platform_syscall_x86_64_macos.s
// （raw 入口）+ 生成器的 ls_plat_syscallN 包装。
//
// 返回约定：>= 0 成功；< 0 失败，值为 -errno。
// nr 是 Darwin BSD syscall 号（不含 0x2000000 偏移，装配由 .s 负责）。
// ------------------------------------------------------------
extern ls_bit64 ls_plat_syscall0:(ls_bit64)nr;
extern ls_bit64 ls_plat_syscall1:(ls_bit64)nr, a1:(ls_bit64)a1;
extern ls_bit64 ls_plat_syscall2:(ls_bit64)nr, a1:(ls_bit64)a1, a2:(ls_bit64)a2;
extern ls_bit64 ls_plat_syscall3:(ls_bit64)nr, a1:(ls_bit64)a1, a2:(ls_bit64)a2, a3:(ls_bit64)a3;
extern ls_bit64 ls_plat_syscall4:(ls_bit64)nr, a1:(ls_bit64)a1, a2:(ls_bit64)a2, a3:(ls_bit64)a3, a4:(ls_bit64)a4;
extern ls_bit64 ls_plat_syscall5:(ls_bit64)nr, a1:(ls_bit64)a1, a2:(ls_bit64)a2, a3:(ls_bit64)a3, a4:(ls_bit64)a4, a5:(ls_bit64)a5;
extern ls_bit64 ls_plat_syscall6:(ls_bit64)nr, a1:(ls_bit64)a1, a2:(ls_bit64)a2, a3:(ls_bit64)a3, a4:(ls_bit64)a4, a5:(ls_bit64)a5, a6:(ls_bit64)a6;

// ------------------------------------------------------------
// G. mmap（Arena 扩容 / 链接器映射段的物理前提）
//
// 典型用法：
//   ls_plat_mmap(0, len, PLAT_PROT_READ | PLAT_PROT_WRITE,
//                PLAT_MAP_PRIVATE | PLAT_MAP_ANON, 0 - 1, 0)
// ------------------------------------------------------------
extern ls_bit64 ls_plat_mmap:(ls_bit64)addr, len:(ls_bit64)len, prot:(ls_bit64)prot, flags:(ls_bit64)flags, fd:(ls_bit64)fd, off:(ls_bit64)off;
extern ls_bit64 ls_plat_munmap:(ls_bit64)addr, len:(ls_bit64)len;
extern ls_bit64 ls_plat_mprotect:(ls_bit64)addr, len:(ls_bit64)len, prot:(ls_bit64)prot;

// ------------------------------------------------------------
// H. 文件 IO 原语（链接器写 Mach-O 必需）
// ------------------------------------------------------------
extern ls_bit64 ls_plat_open:(ls_bit64)path, flags:(ls_bit64)flags, mode:(ls_bit64)mode;
extern ls_bit64 ls_plat_read:(ls_bit64)fd, buf:(ls_bit64)buf, n:(ls_bit64)n;
extern ls_bit64 ls_plat_write:(ls_bit64)fd, buf:(ls_bit64)buf, n:(ls_bit64)n;
extern ls_bit64 ls_plat_close:(ls_bit64)fd;
extern ls_bit64 ls_plat_lseek:(ls_bit64)fd, off:(ls_bit64)off, whence:(ls_bit64)whence;

// ------------------------------------------------------------
// I. 对齐辅助（纯算术）
// ------------------------------------------------------------
extern ls_bit64 ls_plat_is_aligned:(ls_bit64)p, a:(ls_bit64)a;
extern ls_bit64 ls_plat_align_up:(ls_bit64)v, a:(ls_bit64)a;

// ------------------------------------------------------------
// J. 进程 / 环境原语（2026-12-19 补，LSS 去 libc 依赖）
//
//   实现在 src/platgen/ls_platform_syscall_x86_64_macos.s（同 abort 的做法，
//   直接写汇编，不走生成器）—— 因此 check_contract 的 GEN_SIDE 白名单里有这几个。
//
//   调用顺序（getenv 必需）：
//       main(argc, argv, envp) 开头先调一次 ls_plat_envp_set(envp)
//       之后 ls_plat_getenv("NAME") 才拿得到值（没设 → 返回 0）
//
//   ls_plat_getenv(name)                -> value 指针 / 0（找不到）
//   ls_plat_envp_set(envp)              -> 0（把 main 的 envp 存进全局槽）
//   ls_plat_realpath(path, outbuf)      -> outbuf / 0（open+fcntl(F_GETPATH)）
//   ls_plat_spawn(path, argv, envp)     -> pid>0 父进程 / <0 失败（子进程 execve，
//                                          失败 _exit(127)，不返回）
//   ls_plat_waitpid(pid, status, opts)  -> 0 成功 / <0 失败（wait4；status 写入）
//                                          opts=0 阻塞；status 是 wait4 的 raw status
// ------------------------------------------------------------
extern ls_bit64 ls_plat_envp_set:(ls_bit64)envp;
extern ls_bit64 ls_plat_getenv:(ls_bit64)name;
extern ls_bit64 ls_plat_realpath:(ls_bit64)path, outbuf:(ls_bit64)outbuf;
extern ls_bit64 ls_plat_spawn:(ls_bit64)path, argv:(ls_bit64)argv, envp:(ls_bit64)envp;
extern ls_bit64 ls_plat_waitpid:(ls_bit64)pid, status:(ls_bit64)status, opts:(ls_bit64)opts;
