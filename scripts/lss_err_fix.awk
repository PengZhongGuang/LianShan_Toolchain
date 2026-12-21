# LSS: 把编译器报错里的行号减 1（套皮前言占 1 行）
#   "错误：期待表达式（语法错误），行 7:14" -> "行 6:14"
{
  n = $0
  i = index(n, "行 ")
  if (i > 0) {
    rest = substr(n, i + 3)
    split(rest, a, ":")
    v = a[1] + 0
    sub("行 " v, "行 " (v - 1), n)
  }
  print n
}
