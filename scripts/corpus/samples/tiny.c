// tiny.c - a two-function C program for the corpus matrix.
// Module: corpus (C11).
// Owns: add and main, so a build has one call to recover.
// Depends: a hosted C compiler. No headers beyond what the compiler provides.
int add(int a, int b) {
    return a + b;
}

int main(void) {
    return add(1, 2);
}
