// stl.cpp - the C++ standard library templates that programs compile for themselves.
// Module: data (C++17).
// Owns: which containers, strings, streams and algorithms get instantiated, for which sizes.
// Depends: the compiler's own headers. Built by build.py, never by CMake.
//
// The code of vector<T> depends on the size of T and on how T is copied, so one type of each
// kind stands for all of them, and harvest.py leaves the type out of the name.
#include <algorithm>
#include <condition_variable>
#include <deque>
#include <fstream>
#include <functional>
#include <iostream>
#include <list>
#include <map>
#include <memory>
#include <mutex>
#include <numeric>
#include <random>
#include <regex>
#include <set>
#include <sstream>
#include <stdexcept>
#include <string>
#include <thread>
#include <unordered_map>
#include <unordered_set>
#include <vector>

struct P12 {
    int a[3];
    bool operator<(const P12 &o) const { return a[0] < o.a[0]; }
};
struct P16 {
    void *p;
    long long n;
    bool operator<(const P16 &o) const { return n < o.n; }
};
struct P24 {
    long long v[3];
    bool operator<(const P24 &o) const { return v[0] < o.v[0]; }
};
struct P32 {
    long long v[4];
    bool operator<(const P32 &o) const { return v[0] < o.v[0]; }
};
struct Rec {
    std::string name;
    int id;
    bool operator<(const Rec &o) const { return id < o.id; }
};
struct Base {
    virtual ~Base() {}
    virtual int run() = 0;
};

template class std::basic_string<char>;
template class std::basic_string<wchar_t>;
template class std::basic_string<char16_t>;
template class std::vector<char>;
template class std::vector<short>;
template class std::vector<int>;
template class std::vector<long long>;
template class std::vector<float>;
template class std::vector<double>;
template class std::vector<void *>;
template class std::vector<P12>;
template class std::vector<P16>;
template class std::vector<P24>;
template class std::vector<P32>;
template class std::vector<bool>;
template class std::vector<std::string>;
template class std::vector<std::wstring>;
template class std::vector<Rec>;
template class std::vector<std::vector<int>>;
template class std::vector<std::shared_ptr<Base>>;
template class std::deque<int>;
template class std::deque<void *>;
template class std::deque<std::string>;
template class std::list<int>;
template class std::list<void *>;
template class std::list<std::string>;
template class std::map<int, int>;
template class std::map<int, void *>;
template class std::map<void *, void *>;
template class std::map<std::string, int>;
template class std::map<std::string, std::string>;
template class std::map<std::wstring, std::wstring>;
template class std::set<int>;
template class std::set<void *>;
template class std::set<std::string>;
template class std::unordered_map<int, int>;
template class std::unordered_map<void *, void *>;
template class std::unordered_map<unsigned long long, void *>;
template class std::unordered_map<std::string, int>;
template class std::unordered_map<std::string, std::string>;
template class std::unordered_set<int>;
template class std::unordered_set<void *>;
template class std::unordered_set<std::string>;
template class std::shared_ptr<Base>;
template class std::shared_ptr<int>;
template class std::weak_ptr<Base>;
template class std::unique_ptr<Base>;
template class std::function<void()>;
template class std::function<int(int)>;
template class std::basic_stringstream<char>;
template class std::basic_stringstream<wchar_t>;
template class std::basic_stringbuf<char>;
template class std::basic_filebuf<char>;
template class std::basic_ifstream<char>;
template class std::basic_ofstream<char>;
template class std::basic_fstream<char>;

// Sorting, searching and the numeric helpers over one element type.
template <class T> void algorithms(std::vector<T> &v, const T &x) {
    auto more = [](const T &a, const T &b) { return b < a; };
    std::sort(v.begin(), v.end());
    std::sort(v.begin(), v.end(), more);
    std::stable_sort(v.begin(), v.end());
    std::partial_sort(v.begin(), v.begin() + 3, v.end());
    std::nth_element(v.begin(), v.begin() + 3, v.end());
    std::make_heap(v.begin(), v.end());
    std::push_heap(v.begin(), v.end());
    std::pop_heap(v.begin(), v.end());
    std::reverse(v.begin(), v.end());
    std::rotate(v.begin(), v.begin() + 1, v.end());
    std::inplace_merge(v.begin(), v.begin() + 2, v.end());
    v.insert(std::lower_bound(v.begin(), v.end(), x), x);
    v.erase(std::upper_bound(v.begin(), v.end(), x), v.end());
    v.push_back(x);
    v.emplace_back(x);
    v.insert(v.end(), v.begin(), v.begin() + 1);
}

void use_algorithms(void **out) {
    static std::vector<char> c;
    static std::vector<short> s;
    static std::vector<int> i;
    static std::vector<unsigned> u;
    static std::vector<long long> q;
    static std::vector<unsigned long long> uq;
    static std::vector<float> f;
    static std::vector<double> d;
    static std::vector<void *> p;
    static std::vector<P12> p12;
    static std::vector<P16> p16;
    static std::vector<P24> p24;
    static std::vector<P32> p32;
    static std::vector<std::string> str;
    static std::vector<Rec> rec;
    algorithms(c, 'a');
    algorithms(s, short(1));
    algorithms(i, 1);
    algorithms(u, 1u);
    algorithms(q, 1ll);
    algorithms(uq, 1ull);
    algorithms(f, 1.0f);
    algorithms(d, 1.0);
    algorithms(p, out[0]);
    algorithms(p12, P12());
    algorithms(p16, P16());
    algorithms(p24, P24());
    algorithms(p32, P32());
    algorithms(str, std::string("x"));
    algorithms(rec, Rec());
    std::mt19937 gen(std::random_device{}());
    std::mt19937_64 gen64(5);
    std::shuffle(i.begin(), i.end(), gen);
    std::shuffle(q.begin(), q.end(), gen64);
    out[1] = i.data();
    out[2] = q.data();
}

void use_text(const char *path, std::string &out) {
    std::ifstream in(path, std::ios::binary);
    std::ofstream to(out);
    std::stringstream ss;
    std::wstringstream ws;
    std::string line;
    std::wstring wide;
    ss << in.rdbuf() << 1 << 2u << 3ll << 4.5 << 'c' << "s" << line << std::hex << (void *)path;
    ws << 1 << L"w" << 2.5 << wide;
    while (std::getline(in, line))
        out += line + "\n" + std::to_string(line.size()) + std::to_string(1.5);
    while (std::getline(ss, line, ','))
        out.append(line).append(3, 'x').insert(0, "y");
    ws >> wide;
    out.replace(out.find("a"), 1, "bc");
    out += out.substr(1, 2) + std::to_string(std::stoi(out) + std::stoll(out) + std::stod(out));
    std::cout << out << std::endl;
    std::wcout << wide << std::endl;
    std::cerr << line.compare("x") << (line == out) << (line < out) << line.rfind('x');
    to << out;
}

void use_regex(const std::string &text, std::vector<std::string> &out) {
    std::regex re("([a-z]+)([0-9]*)", std::regex::icase);
    std::smatch m;
    if (std::regex_match(text, m, re) || std::regex_search(text, m, re))
        out.push_back(m[1].str());
    out.push_back(std::regex_replace(text, re, "$2"));
    for (std::sregex_iterator it(text.begin(), text.end(), re), end; it != end; ++it)
        out.push_back(it->str());
}

void use_threads(std::map<std::string, int> &names, std::function<void()> job) {
    static std::mutex lock;
    static std::condition_variable ready;
    static std::unordered_map<std::string, int> fast;
    static std::map<int, std::string> by;
    static std::once_flag once;
    std::call_once(once, [&] { names["once"]++; });
    std::thread worker([&] {
        std::unique_lock<std::mutex> hold(lock);
        ready.wait_for(hold, std::chrono::milliseconds(5));
        fast["a"] += names["b"]++;
        by[3] = "c";
        by.emplace(4, "d");
        job();
    });
    ready.notify_all();
    worker.join();
    auto made = std::make_shared<Rec>();
    if (names.erase("x") + fast.erase("y") + by.erase(3) > 2 || names.find("z") == names.end())
        throw std::runtime_error("no " + made->name);
    if (fast.count("q"))
        throw std::out_of_range("range");
}
