// tiny.cpp - a small C++ method so the corpus has a this-call.
// Module: corpus (C++17).
// Owns: Point::sum. RTTI and exceptions are flags, not part of the source.
// Depends: a hosted C++ compiler. No standard library headers.
struct Point {
    int x;
    int y;
    int sum() const { return x + y; }
};

int main() {
    Point p;
    p.x = 1;
    p.y = 2;
    return p.sum();
}
