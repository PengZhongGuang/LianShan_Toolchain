module demo3;

open ls_bit64 addone:(ls_bit64)x{
    return x + 1;
}

open ls_bit64 main:(){
    ls_bit64 v = 41;
    ls_bit64 r1 = addone:x:v;
    return r1;
}
