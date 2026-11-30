// M&B F17 (docs/c2/c2force.md "Mount & Blade F17"): an element pointer used for a field test and kept across a call.
// fold: every use through tr, so the add is two-address in the index's register and 13.10's scheduler breaks the
// field load's dependence on it: `mov eax, [esi+edx+32]; add esi, edx`. lea: the field test read through the array
// expression, so the optimiser numbers &g->troops[ids[j]] once and the add defines that value's register itself:
// `lea esi, [eax+ecx]; mov eax, [esi+32]` (M&B 0x5181c0's original).
struct tstring { int pos; char *buf; int cap; int len; };
struct Troop { tstring name; tstring key; unsigned __int64 flags30; char pad[0x508 - 0x28]; };
struct G { char pad[0x13a00]; Troop *troops; };
tstring *find(tstring *k);
void use(tstring *s);
void push(char c);

void fold(G *g, int *ids, int n)
{
    for (int j = 0; j < n; j++) {
        push(' ');
        Troop *tr = &g->troops[ids[j]];
        if ((tr->flags30 & 0x10) != 0) {
            tstring *nm = find(&tr->key);
            if (nm == 0)
                nm = (tstring *)tr;
            use(nm);
        } else {
            use(&tr->key);
        }
    }
}

void lea(G *g, int *ids, int n)
{
    for (int j = 0; j < n; j++) {
        push(' ');
        Troop *tr = &g->troops[ids[j]];
        if ((g->troops[ids[j]].flags30 & 0x10) != 0) {
            tstring *nm = find(&tr->key);
            if (nm == 0)
                nm = (tstring *)tr;
            use(nm);
        } else {
            use(&tr->key);
        }
    }
}
