// c2trace.dll's name limits (tests/probes/c2force_dll_names.py, audit B4): a member function of a template whose decorated
// name is 279 characters, over the 255 the directive parsers read before (EASTL hashtable / rbtree instantiations run
// to 797). The body is tests/data/c2force/force.c's twowebs: i has two webs.
int h(int);
int g;
struct ParameterTypeWithAVeryLongNameNumberOneForTheDecoratedNameLimitProbe {};
struct ParameterTypeWithAVeryLongNameNumberTwoForTheDecoratedNameLimitProbe {};
struct ParameterTypeWithAVeryLongNameNumberThreeForTheDecoratedNameLimitProbe {};
template <class A, class B, class C> struct ContainerTemplateWithALongNameForTheProbe {
    static int twowebs(const int *p, int n);
};
template <class A, class B, class C> int ContainerTemplateWithALongNameForTheProbe<A, B, C>::twowebs(const int *p, int n)
{
    int i, s = 0;
    for (i = 0; i < n; i++)
        s += p[i] * 3;
    s = h(s);
    for (i = 0; i < n; i++)
        s ^= p[i] + i;
    g = s;
    return s;
}
template struct ContainerTemplateWithALongNameForTheProbe<ParameterTypeWithAVeryLongNameNumberOneForTheDecoratedNameLimitProbe,
    ParameterTypeWithAVeryLongNameNumberTwoForTheDecoratedNameLimitProbe,
    ParameterTypeWithAVeryLongNameNumberThreeForTheDecoratedNameLimitProbe>;
