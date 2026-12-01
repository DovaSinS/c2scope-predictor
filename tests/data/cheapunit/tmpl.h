// cheapunit test header: a class template whose member body is here, not in the unit
#ifndef CHEAPUNIT_TMPL_H
#define CHEAPUNIT_TMPL_H
template <class T> struct Box {
    T v;
    T get() const { return v + 1; }
};
struct Acc { int a, b; };
#endif
