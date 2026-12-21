# 「标签式实参」vs「位置式实参」示例

## 一句话

连山调函数时，实参可以带名字（`addone:x:v`），也可以不带名字（`addone:v`）。
**C 版 `GCC_ls_bin` 只认不带名字的（位置式）；自举版 `main_ls_bin4` 两种都认。**

---

## 1. 位置式实参（两版都认）✅

```ls
module demo;

open ls_bit64 addone:(ls_bit64)x{
    return x + 1;
}

open ls_bit64 main:(){
    ls_bit64 v = 41;
    ls_bit64 r1 = addone:v;      // 实参只给值
    ls_bit64 r2 = addone:41;     // 字面量也行
    ls_bit64 r3 = addtwo:2, 3;   // 多个实参按顺序
    return r1 + r2 + r3;
}

open ls_bit64 addtwo:(ls_bit64)a, (ls_bit64)b{
    return a + b;
}
```

- `GCC_ls_bin`：✅ 通过
- `main_ls_bin4`：✅ 通过

## 2. 标签式实参（只有自举版认）❌ C 版报错

```ls
module demo;

open ls_bit64 addone:(ls_bit64)x{
    return x + 1;
}

open ls_bit64 main:(){
    ls_bit64 v = 41;
    ls_bit64 r1 = addone:x:v;   // 实参写成 "形参名:值"
    return r1;
}
```

- `GCC_ls_bin`：❌ 
  ```
  解析错误: demo.ls:9:26: 实参中不允许调用函数：被调函数的实参不能是函数调用
          ls_bit64 r1 = addone:x:v;
                               ^
  ```
- `main_ls_bin4`：✅ 通过

C 版把 `addone:x:v` 里的 `x:v` 当成了「一次函数调用」，于是报「实参中不允许调用函数」。

---

## 3. 现状：4 个 network 模块全是标签式

`src/network/` 里这些调用全是标签式：

| 文件 | 行 | 代码 |
|---|---|---|
| ls_net_sha256.ls | 259 | `ls_bit64 sg0 = ls_sha_gamma0:x:v15;` |
| ls_net_aes.ls | 199 | `ls_bit64 word = ls_aes_sbox_word:k:w;` |
| ls_net_prf.ls | 49 | `ls_hmac_sha256:key:secret, klen:slen, data:lseed, ...` |
| ls_net_url.ls | — | 能过（这个文件里标签式少/写法能兼容） |

所以 **`GCC_ls_bin` 编这 4 个文件会直接报错**，`main_ls_bin4` 没问题。

## 4. 两个改法

- **A. 全改成位置式**：`ls_sha_gamma0:x:v15` → `ls_sha_gamma0:v15`
  机械替换，改完两版都能编，六步脚本能一路走通。
- **B. 不动代码**：脚本第三步写 `TOOL_MAIN_TestReport.md` 停 —— 但第一步（C 版编）就卡，后面走不到。

---

## 5. 还有个附带限制

想定义「带标签的形参」只有一种写法：`open ls_bit64 f:标签:(类型)变量名{...}`。

但这个写法**两版都报错**（试着把标签和变量名写成同一个字也不行）：

```ls
open ls_bit64 addone:x:(ls_bit64)x{ ... }   // C: 该函数声明/实现不合法 … 行 4:22
open ls_bit64 addone:x:(ls_bit64)v{ ... }   // C: 同上
```

所以现在 4 个模块里的形参都是 `(ls_bit64)x`（无名形参），标签只出现在**调用**那一侧 —— C 版不认的是**实参**那一侧。
