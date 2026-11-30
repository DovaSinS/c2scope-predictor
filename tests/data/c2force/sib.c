/* c2force swap on an address-folded integer add (M&B 0x4caa40, F16 papercut 1): the OPADD a[1] + b[2] is no
 * instruction of its own, it becomes the address of the load, `[base + index]`, and its operand sort decides which
 * register is the base. opsites reads the order off the SIB pair, and the derive emits the swap. */
char sib(const int *a, const int *b)
{
    return *(const char *)(a[1] + b[2]);
}
