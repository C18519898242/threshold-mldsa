// Offline cost experiment only. Synthetic coins, no keys or signing.
// Build and exercise with bench_sampler.py on little-endian x86-64.
#include <array>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <vector>
#include <sys/random.h>
#include <cerrno>

using U = uint64_t;
using Wide = unsigned __int128;

static void require(bool ok);

struct Coins {
    explicit Coins(U seed, bool os) : state(seed), system(os) {}
    U state, words = 0;
    bool system;
    U buffer[8192];
    U next() {
        U pos = words++ % 8192;
        if (system) {
            if (pos == 0) {
                auto* dst = reinterpret_cast<unsigned char*>(buffer);
                size_t left = sizeof buffer;
                while (left) {
                    auto got = getrandom(dst, left, 0);
                    if (got < 0 && errno == EINTR) continue;
                    require(got > 0);
                    left -= size_t(got);
                    dst += got;
                }
            }
            return buffer[pos];
        }
        // SplitMix64 for reproducible workloads, never for cryptography.
        U z = (state += 0x9e3779b97f4a7c15ULL);
        z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
        z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
        return z ^ (z >> 31);
    }
};

static void require(bool ok) {
    if (!ok) {
        std::fprintf(stderr, "invalid table, failed check or exhausted proposal budget\n");
        std::exit(1);
    }
}

template<class T> static void read(T& v) {
    require(std::fread(&v, sizeof v, 1, stdin) == 1);
}

// Sign plus unsigned magnitude in units 2^-F. Midpoint is implicit.
// Prefix has P fractional bits. Draw only the remaining bits on success.
template<int F> using Index = std::array<U, F/64+2>;
template<int F, int P>
static Index<F> finish(Coins& c, U sign, U prefix) {
    Index<F> out;
    for (int j=0; j<F/64; ++j) out[j] = c.next();
    out[F/64-1] = (out[F/64-1] >> P) | (prefix << (64-P));
    out[F/64] = prefix >> P;
    out[F/64+1] = sign;
    return out;
}

struct Probability { U exponent, threshold; };

// floor(log(2)*2^56), then floor(2^112 / L). All coefficients are public.
constexpr U L = 49946518145322873ULL;
constexpr U inv = U((Wide(1)<<112)/L);
constexpr auto coefficients() {
    std::array<U,19> a{};
    U fac = 1;
    for (int i=0; i<=18; ++i) {
        if (i) fac *= i;
        a[i] = (U(1)<<60)/fac;
    }
    return a;
}

static Probability probability(U x) {
    constexpr auto a = coefficients();
    U t = U((Wide(x)*x) >> 57);
    U e = U((Wide(t)*inv) >> 112);
    U r = t - e*L;
    U adjust = U(r >= L);
    e += adjust;
    r -= adjust*L;
    U v = a[18];
    for (int i=17; i>=0; --i) v = a[i] - U((Wide(v)*r) >> 56);
    return {e, v};
}

// Scan all 320 bits even for exponent zero. No shifts by 64.
template<class Source> static U bernoulli(Source& c, Probability p) {
    U bad = 0;
    for (U j=0; j<5; ++j) {
        U full = -U(j < p.exponent/64);
        U part = -U(j == p.exponent/64) & ((U(1) << (p.exponent%64))-1);
        bad |= c.next() & (full | part);
    }
    U v = c.next() >> 4;
    return U(bad == 0) & U(v < p.threshold);
}

static void check_coins() {
    struct Test {
        U data[6]{};
        int i = 0;
        U next() { return data[i++]; }
    };
    for (U e=0; e<=288; ++e) {
        for (U bit=0; bit<320; ++bit) {
            Test t;
            t.data[bit/64] = U(1)<<(bit%64);
            require(bernoulli(t, {e,1}) == U(bit>=e) && t.i==6);
        }
    }
    Test tie;
    tie.data[5] = 16;
    require(bernoulli(tie, {0,1}) == 0);
}

template<int A, int F>
static Index<F> reject(Coins& c, U& calls) {
    for (int i=0; i<4096; ++i) {
        ++calls;
        Wide z = Wide(c.next())*A;
        U valid = U(U(z) >= (U(0)-U(A))%A);
        U bits = c.next();
        U x = (U(z >> 64) << 56) | (bits >> 8);
        U pass = bernoulli(c, probability(x));
        if (valid & pass) return finish<F,56>(c,bits&1,x);
    }
    require(false);
    return {};
}

// Signed little-endian Q(T), T = 64*(W-1). One word for sign/integer.
template<int W> struct Fixed {
    U w[W];
    U at_least(const Fixed& b) const { // nonnegative CDF values only
        U borrow = 0;
        for (int i=0; i<W; ++i) {
            Wide diff = Wide(w[i])-b.w[i]-borrow;
            borrow = U(diff >> 127);
        }
        return 1-borrow;
    }
    // floor(this*h/2^P) + b. Sign-extend the high multiplication word.
    template<int P> void step(U h, const Fixed& b) {
        U top = 0, sign = w[W-1] >> 63;
        for (int i=0; i<W; ++i) {
            Wide t = Wide(w[i])*h+top;
            top = U(t>>64);
            w[i] = U(t);
        }
        top -= sign*h;
        U carry = 0;
        for (int i=0; i<W; ++i) {
            U high = i+1<W ? w[i+1] : top;
            U shifted = (w[i]>>P) | (high<<(64-P));
            Wide s = Wide(shifted) + b.w[i] + carry;
            carry = U(s>>64);
            w[i] = U(s);
        }
    }
};

template<int A, int P, int B0, int W, int N>
struct Inverse {
    using V = Fixed<W>;
    using Row = std::array<V,2*N>;
    static constexpr int T = (W-1)*64;
    std::array<V,8*A> cuts;
    std::vector<Row> table;
    Inverse() : table(8*A) {
        read(cuts);
        for (auto& r : table) read(r);
    }
    // Fold the uniform quantile to [1/2,1), including the midpoint bit.
    // For negative outputs a tie must select the smaller magnitude bin.
    U prefix(V q, U sign) const {
        static_assert(T>B0 && T-B0<=64);
        q.w[0] -= sign; // one T-bit ulp, midpoint has at least one trailing zero
        U seg = 0;
        Row selected{};
        for (int s=0; s<8*A; ++s) {
            U mask = -q.at_least(cuts[s]);
            seg = (seg & ~mask) | (U(s) & mask);
            for (int j=0; j<2*N; ++j) {
                const volatile U* src = table[s][j].w;
                for (int k=0; k<W; ++k) {
                    U& dst = selected[j].w[k];
                    dst ^= (dst ^ src[k]) & mask;
                }
            }
        }
        U h = 0;
        for (int j=P-4; j>=0; --j) {
            U mid = h | (U(1)<<j);
            V y = selected.back();
            for (int i=2*N-2; i>=0; --i) y.template step<P>(mid,selected[i]);
            h |= q.at_least(y)<<j;
        }
        return (seg<<(P-3)) | h;
    }
    template<int F> Index<F> sample(Coins& c) const {
        V q{};
        for (int i=0; i<W-1; ++i) q.w[i] = c.next();
        U sign = q.w[W-2] >> 63;
        q.w[W-2] |= U(1)<<63;
        // T-B0 is exactly one word for ExportCompat.
        constexpr int bit = T-B0-1;
        q.w[0] = ((q.w[0] >> bit) | 1) << bit;
        return finish<F,P>(c,sign,prefix(q,sign));
    }
};

template<int A, int P, int B0, int W, int N, int F>
static void run(const char* name, int count, int rounds) {
    Inverse<A,P,B0,W,N> cdf;
    U probes;
    read(probes);
    require(probes >= 16);
    for (U i=0; i<probes; ++i) {
        Fixed<W> q;
        U sign, y;
        read(q); read(sign); read(y);
        require(cdf.prefix(q,sign) == y);
    }
    std::vector<Index<F>> output(count);
    for (int round=0; round<=rounds; ++round) {
        for (int turn=0; turn<4; ++turn) {
            bool use_cdf = ((turn&1) == (round&1));
            bool os = (turn>=2);
            Coins c(0x1234567800000000ULL+U(round),os);
            U trials = 0;
            auto start = std::chrono::steady_clock::now();
            if (use_cdf) {
                for (auto& v : output) v = cdf.template sample<F>(c);
            } else {
                for (auto& v : output) v = reject<A,F>(c,trials);
            }
            auto end = std::chrono::steady_clock::now();
            U digest = 0;
            double sum = 0, squares = 0;
            for (auto& v : output) {
                for (U x : v) digest = (digest ^ x)*0x100000001b3ULL;
                require(v[F/64]<A && v[F/64+1]<2);
                double x = (v[F/64]+v[F/64-1]*0x1p-64)*(v[F/64+1] ? -1 : 1);
                sum += x;
                squares += x*x;
            }
            require(sum/count > -0.06 && sum/count < 0.06);
            require(squares/count > 0.92 && squares/count < 1.08);
            require(c.words == (use_cdf ? U(count)*(W-1+F/64) : trials*8+U(count)*(F/64)));
            double ms = std::chrono::duration<double,std::milli>(end-start).count();
            std::printf("%s,%s,%s,%d,%d,%.3f,%llu,%llu,%016llx,%.6f,%.6f\n",
                        name,use_cdf ? "cdf" : "reject",os ? "system" : "synthetic",round,count,ms,
                        (unsigned long long)trials,(unsigned long long)c.words*8,
                        (unsigned long long)digest,sum/count,squares/count);
            std::fflush(stdout);
        }
    }
}

int main(int argc, char** argv) {
    require(argc == 2);
    int rounds = std::atoi(argv[1]);
    require(rounds>=0 && rounds<=100);
    check_coins();
    U tests;
    read(tests);
    require(tests >= 500);
    for (U i=0; i<tests; ++i) {
        U x,e,v;
        read(x); read(e); read(v);
        auto p = probability(x);
        require(p.exponent==e && p.threshold==v);
    }
    std::puts("profile,method,source,round,coordinates,ms,trials,coin_bytes,digest,mean,second_moment");
    run<17,49,306,6,88,256>("MLDSA44",32*2050,rounds);
    run<20,49,386,8,104,320>("MLDSA65Default",16*2818,rounds);
    run<20,48,384,8,104,320>("MLDSA65ExportCompat",10*2818,rounds);
    require(std::fgetc(stdin)==EOF);
}
