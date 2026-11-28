__declspec(noinline) int f(int x, int y, int z, int w)
{
    int a, b, c, d;
    c = 0;
    b = 0;
    a = x * 7 + y;
    b = y * 5 - z;
    c = (z * 3) ^ w;
    d = (w * 9) | x;
    return ((a & b) + (c | d)) * ((b ^ c) + (d & a)) + (a ^ d) + (b | c);
}
