// Offline diffuse irradiance and omnidirectional radiance for the testing bay.
// clang++ -std=c++20 -O3 -pthread -Wall -Wextra -Werror tools/bake_gi.cpp -o tools/bake_gi
#include <algorithm>
#include <array>
#include <atomic>
#include <bit>
#include <chrono>
#include <cmath>
#include <cstdint>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <limits>
#include <numbers>
#include <span>
#include <sstream>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

namespace {
using std::uint32_t;
using std::uint64_t;
constexpr int width = 512, height = 512, nx = 24, ny = 8, nz = 16;
constexpr int floorSpp = 64, probeSpp = 512, bounces = 3;
constexpr uint32_t seed = 0x7c31b52d;
constexpr float pi = std::numbers::pi_v<float>, epsilon = 0.0001f;
enum Axis { X, Y, Z };

struct Vec {
    float x, y, z;
    constexpr float operator[](int i) const { return i == X ? x : i == Y ? y : z; }
    constexpr float& operator[](int i) { return i == X ? x : i == Y ? y : z; }
    Vec operator+(Vec b) const { return {x+b.x, y+b.y, z+b.z}; }
    Vec operator-(Vec b) const { return {x-b.x, y-b.y, z-b.z}; }
    Vec operator*(Vec b) const { return {x*b.x, y*b.y, z*b.z}; }
    constexpr Vec operator*(float k) const { return {x*k, y*k, z*k}; }
};

constexpr Vec low{-30, 0, -20}, high{30, 14, 20};
constexpr float panelX = 1.5f, panelZ = 1.f;
constexpr Vec concrete{.12f,.13f,.15f}, deck{.08f,.09f,.11f}, slate{.14f,.16f,.19f};
constexpr Vec steel{.10f,.11f,.13f}, curb{.24f,.26f,.29f};
constexpr Vec white{.68f,.80f,1}, cyan{.06f,.85f,.68f}, amber{1,.45f,.04f};

constexpr float luminance(Vec v) { return .2126f*v.x + .7152f*v.y + .0722f*v.z; }
Vec limit(Vec v) {
    float l = luminance(v);
    return l > 25 ? v * (25 / l) : v;
}

struct Pcg32 {
    uint64_t state;
    explicit Pcg32(uint32_t index) : state((uint64_t(seed) << 32) | index) {
        next();
        next();
    }
    uint32_t next() {
        uint64_t old = state;
        state = old * 6364136223846793005ULL + 1442695040888963407ULL;
        return std::rotr(uint32_t(((old >> 18) ^ old) >> 27), int(old >> 59));
    }
    float uniform() { return (next() >> 8) * 0x1p-24f; }
};

struct Box { Vec lo, hi, rho; };

// One bank is a set of coplanar rectangles. The gaps between bays are
// non-emissive. Sample the whole envelope on indirect paths, rejecting gaps.
struct Bank {
    int axis, along, across;
    float plane, sign, center, span, pitch, halfLength;
    int count;
    Vec emission;
    float power;
    constexpr float start(int i) const { return (i - .5f*(count-1))*pitch - halfLength; }
    constexpr float end(int i) const { return start(i) + 2*halfLength; }
    bool lit(float u) const {
        float s = u - start(0);
        return s - std::floor(s / pitch)*pitch <= 2*halfLength;
    }
};

constexpr int bankCount = 11, maxSolids = 48;
constexpr float pierDepth = .28f, trussBottom = high.y - .9f;
// Six room faces are implicit in trace(). The flat array holds the
// piers and trusses; the wall emitters lie flush with the room faces.
struct Scene {
    std::array<Box, maxSolids> solids{};
    int size = 0;
    struct Cluster { int begin, end; };
    std::array<Cluster, 5> clusters{};
    std::array<Bank, bankCount> banks{};
    int lightCount = 0;
    constexpr void box(Vec a, Vec b, Vec rho) { solids.at(size++) = {a,b,rho}; }
    constexpr void bank(int axis, float plane, float sign, float center, float span,
              float pitch, float length, int count, Vec emission) {
        banks.at(lightCount++) = {axis, axis == X ? Z : X, axis == Y ? Z : Y,
            plane,sign,center,span,pitch,length*.5f,count,emission,luminance(emission)*span};
    }

    constexpr Scene() {
        // Four wall clusters: brushed kick plates, piers and corner posts.
        int group = 0;
        for (int a : {X,Z}) for (float s : {-1.f,1.f}) {
            int first = size, t = a == X ? Z : X;
            float wall = high[a]*s;
            auto trim = [&](float u, float half, float depth, float h, Vec rho) {
                Vec l{}, r{};
                l[a] = std::min(wall, wall-s*depth);
                r[a] = std::max(wall, wall-s*depth);
                l[t] = u-half;
                r[t] = u+half;
                r.y = h;
                box(l,r,rho);
            };
            trim(0, high[t], .08f, .16f, curb);
            int count = a == X ? 6 : 10;
            float pitch = 2*high[t]/count;
            for (int i=1; i<count; ++i)
                trim(i*pitch-high[t], .16f, pierDepth, high.y, slate);
            if (a == X) for (float k : {-1.f,1.f})
                trim(k*(high[t]-pierDepth/2), pierDepth/2, pierDepth, high.y, slate);
            clusters[group++] = {first,size};
            bank(a,wall,-s,high.y-1.4f,.18f,pitch,pitch-.64f,count,cyan*6.6f);
            bank(a,wall,-s,.7f,.22f,pitch,pitch-.96f,count,amber*5.8f);
        }
        int first = size;
        for (float z : {-15.f,-5.f,5.f,15.f})
            box({low.x,trussBottom,z-.09f},{high.x,high.y-.45f,z+.09f},steel);
        for (float x : {-21.f,21.f})
            box({x-.09f,high.y-.75f,low.z},{x+.09f,high.y-.41f,high.z},steel);
        for (float z : {-10.f,0.f,10.f}) {
            box({-25.f,high.y-.04f,z-1.25f},{25.f,high.y,z+1.25f},deck);
            bank(Y,high.y-.04f,-1,z,2.5f,51,50,1,white*12.f);
        }
        clusters[group] = {first,size};
    }

    // Push out through an exposed face, never through the room shell.
    Vec openPoint(Vec p) const {
        constexpr float gap = .005f;
        for (int pass=0; pass<size; ++pass) {
            bool clear = true;
            for (int i=0; i<size; ++i) {
                const auto& [l,h,rho] = solids[i];
                if (p.x < l.x || p.x > h.x || p.y < l.y || p.y > h.y ||
                    p.z < l.z || p.z > h.z) continue;
                float best = 100;
                Vec q = p;
                for (int a : {X,Y,Z}) for (float v : {l[a]-gap,h[a]+gap}) {
                    float dist = std::abs(v-p[a]);
                    if (v > low[a] && v < high[a] && dist < best) {
                        best = dist;
                        q = p;
                        q[a] = v;
                    }
                }
                p = q;
                clear = false;
            }
            if (clear) return p;
        }
        throw std::runtime_error("No open sample location");
    }
};

constexpr Scene scene;
static_assert(scene.lightCount == bankCount);
struct Hit { Vec p, rho; float distance, sign; int axis; };

struct Ray {
    Vec p, inv;
    explicit Ray(Vec o, Vec d) : p(o), inv{
        1/(d.x == 0 ? 1e-20f : d.x), 1/(d.y == 0 ? 1e-20f : d.y),
        1/(d.z == 0 ? 1e-20f : d.z)} {}

    // Branchless slabs. The origin is always outside the opaque geometry.
    float entry(const Box& b) const {
        Vec a = (b.lo-p)*inv, c = (b.hi-p)*inv;
        float near = std::max(std::min(a.x,c.x),std::max(std::min(a.y,c.y),std::min(a.z,c.z)));
        float far = std::min(std::max(a.x,c.x),std::min(std::max(a.y,c.y),std::max(a.z,c.z)));
        return near <= far && near > 0 ? near : 1e30f;
    }

    // Cull entire clusters using the bounding box of the finite ray segment.
    template<bool shadow>
    int intersect(Vec end, float& t) const {
        int id = -1;
        auto visit = [&](int g) {
            auto [first,last] = scene.clusters[g];
            for (int i=first; i<last; ++i) {
                float v = entry(scene.solids[i]);
                if (v < t) {
                    if constexpr (shadow) return true;
                    t = v;
                    id = i;
                }
            }
            return false;
        };
        if ((std::min(p.x,end.x) <= low.x+pierDepth && visit(0)) ||
            (std::max(p.x,end.x) >= high.x-pierDepth && visit(1)) ||
            (std::min(p.z,end.z) <= low.z+pierDepth && visit(2)) ||
            (std::max(p.z,end.z) >= high.z-pierDepth && visit(3)) ||
            (std::max(p.y,end.y) >= trussBottom && visit(4))) return 0;
        return id;
    }
};

int minAxis(Vec t) { return t.x < t.y ? (t.x < t.z ? X : Z) : (t.y < t.z ? Y : Z); }
Hit trace(Vec p, Vec d) {
    Ray ray(p,d);
    Vec outer{d.x<0 ? low.x : high.x, d.y<0 ? low.y : high.y, d.z<0 ? low.z : high.z};
    Vec far = (outer-p)*ray.inv;
    int axis = minAxis(far);
    float t = far[axis];
    int id = ray.intersect<false>(p+d*t,t);
    Vec q = p+d*t, rho = slate;
    if (id >= 0) {
        const Box& b = scene.solids[id];
        Vec a = (b.lo-p)*ray.inv, c = (b.hi-p)*ray.inv;
        axis = minAxis({-std::min(a.x,c.x),-std::min(a.y,c.y),-std::min(a.z,c.z)});
        rho = b.rho;
        q[axis] = d[axis] < 0 ? b.hi[axis] : b.lo[axis];
    } else {
        q[axis] = outer[axis];
        if (axis == Y) {
            rho = deck;
            if (d.y < 0) {
                float u = q.x/panelX, v = q.z/panelZ;
                float seam = std::min(std::abs(u-std::round(u)),std::abs(v-std::round(v)));
                rho = concrete * (seam < .006f ? .78f : 1.f);
            }
        }
    }
    float sign = d[axis] < 0 ? 1.f : -1.f;
    q[axis] += sign*epsilon;
    return {q,rho,t,sign,axis};
}

// Primary next-event estimation: sample a transverse coordinate on a strip,
// then integrate *all* shadow rays along that line. Clipping the ray fan
// against a box's other two slabs gives a t interval. Projecting the box
// through that interval gives its exact shadow on the line.
struct Interval { float lo, hi; };

// Keep only possible blockers, transformed to the bank's local axes.
// All transverse strata and all rectangles in a bank reuse this clipping.
struct Fan {
    struct Clip { float near, far, bottom, top, left, right; };
    std::array<Clip,maxSolids> clips;
    int count = 0;
    float h;

    Fan(Vec p, const Bank& b) : h(b.plane-p[b.axis]) {
        int a = b.axis, u = b.along, v = b.across;
        float invH = 1/h;
        float bottom = std::min(0.f,b.center-p[v]-.5f*b.span);
        float top = std::max(0.f,b.center-p[v]+.5f*b.span);
        float left = std::min(0.f,b.start(0)-p[u]);
        float right = std::max(0.f,b.end(b.count-1)-p[u]);
        for (int i=0; i<scene.size; ++i) {
            const Box& box = scene.solids[i];
            float t0 = (box.lo[a]-p[a])*invH, t1 = (box.hi[a]-p[a])*invH;
            float near = std::max(1e-12f,std::min(t0,t1));
            float far = std::min(1.f,std::max(t0,t1));
            if (near >= far || near >= 1-1e-6f) continue;
            float l = box.lo[u]-p[u], r = box.hi[u]-p[u];
            float lo = box.lo[v]-p[v], hi = box.hi[v]-p[v];
            if (lo > top || hi < bottom || l > right || r < left) continue;
            clips[count++] = {near,far,lo,hi,l,r};
        }
    }
};

template<bool sphere>
double visibleLine(const Fan& fan, float dy, float offset, float left, float right) {
    float h = fan.h;
    float invV = 1/(offset == 0 ? 1e-20f : offset);
    std::array<Interval,maxSolids> shadows;
    int n = 0;
    for (int i=0; i<fan.count; ++i) {
        const auto& box = fan.clips[i];
        float s0 = box.bottom*invV, s1 = box.top*invV;
        float near = std::max(box.near,std::min(s0,s1));
        float far = std::min(box.far,std::max(s0,s1));
        if (near >= far) continue;
        float l = box.left, r = box.right;
        l /= l < 0 ? near : far;
        r /= r > 0 ? near : far;
        if (r <= left || l >= right) continue;
        if (l <= left && r >= right) return 0;
        int j = n++;
        while (j && shadows[j-1].lo > l) {
            shadows[j] = shadows[j-1];
            --j;
        }
        shadows[j] = {l,r};
    }

    // Antiderivatives of 1/r^3 (sphere) and 1/r^4 (cosine receiver).
    double d2 = double(h)*h + double(offset)*offset;
    double invD = 1/std::sqrt(d2);
    auto integral = [&](double x) {
        if constexpr (sphere) return x/std::sqrt(x*x+d2);
        return x/(x*x+d2) + std::atan(x*invD)*invD;
    };
    double sum = 0;
    for (int i=0; i<n; ++i) {
        if (shadows[i].lo > left) sum += integral(shadows[i].lo)-integral(left);
        left = std::max(left,shadows[i].hi);
        if (left >= right) break;
    }
    if (left < right) sum += integral(right)-integral(left);
    double scale = sphere ? 1/(4*pi) : dy/(2*pi);
    return std::max(0.,sum*std::abs(h)*scale/d2);
}

template<bool sphere>
Vec primaryLighting(Vec p, Pcg32& rng) {
    Vec result{};
    for (const Bank& light : scene.banks) {
        if ((p[light.axis]-light.plane)*light.sign <= 0) continue;
        Fan fan(p,light);
        // Denser transverse sampling for the wider overhead strips.
        int strata = (light.axis == Y ? 48 : 4) * (sphere ? probeSpp : floorSpp)/256;
        double sum = 0;
        for (int i=0; i<light.count; ++i) {
            float l = light.start(i)-p[light.along], r = light.end(i)-p[light.along];
            for (int j=0; j<strata; ++j) {
                float offset = light.center-p[light.across] + ((j+rng.uniform())/strata-.5f)*light.span;
                float dy = light.axis == Y ? fan.h : offset;
                sum += visibleLine<sphere>(fan,dy,offset,l,r);
            }
        }
        result = result + light.emission*float(sum*light.span/strata);
    }
    return result;
}

// At a path vertex, select a bank by its approximate projected solid angle.
// Use the center line only for selection; the sample PDF uses the actual
// offset. The CDF along a line is proportional to x / sqrt(x*x + d*d).
Vec direct(const Hit& hit, float select, float across, float along) {
    float weights[bankCount];
    float total = 0;
    Vec p = hit.p;
    // Contiguous groups share a local frame. Approximate the angular
    // length by a softened inverse square falloff beyond the endpoints.
    auto weigh = [&](int begin, int end, int a, int u, int v) {
        for (int i=begin; i<end; ++i) {
            const Bank& b = scene.banks[i];
            float h = b.plane-p[a], offset = b.center-p[v];
            float half = b.end(b.count-1);
            float facing = hit.axis == a ? h*hit.sign :
                           hit.axis == v ? offset*hit.sign+.5f*b.span :
                           half-p[u]*hit.sign;
            float over = std::max(std::abs(p[u])-half,0.f);
            float d2 = h*h+offset*offset+.08f*b.span*b.span+2*over*over;
            float cosine = hit.axis == u ? .55f : facing/std::sqrt(d2);
            float w = h*b.sign < 0 && facing > 0 ? b.power*std::abs(h)*cosine/d2 : 0;
            weights[i] = w;
            total += w;
        }
    };
    weigh(0,4,X,Z,Y);
    weigh(4,8,Z,X,Y);
    weigh(8,11,Y,X,Z);
    float target = select*total;
    int id = 0;
    while (id < bankCount && target >= weights[id]) target -= weights[id++];
    if (id == bankCount) return {};
    const Bank& b = scene.banks[id];
    float h = b.plane-p[b.axis];
    float v = b.center-p[b.across] + (across-.5f)*b.span;
    float l = b.start(0)-p[b.along], r = b.end(b.count-1)-p[b.along];
    float d2 = h*h+v*v;
    float first = l/std::sqrt(d2+l*l), last = r/std::sqrt(d2+r*r);
    float s = first + along*(last-first);
    if (std::abs(s) >= 1) return {};
    float dist = std::sqrt(d2/(1-s*s));
    float u = std::clamp(s*dist,l,r);
    if (!b.lit(p[b.along]+u)) return {};
    Vec delta{};
    delta[b.axis] = h;
    delta[b.across] = v;
    delta[b.along] = u;
    float cosine = hit.sign*delta[hit.axis]/dist;
    if (cosine <= 0) return {};
    float t = 1-1e-5f;
    if (Ray(p,delta).intersect<true>(p+delta,t) >= 0) return {};
    float factor = cosine*std::abs(h)*b.span*(last-first)*total/(pi*d2*weights[id]);
    return limit(b.emission*factor);
}

// Randomly shifted low-discrepancy samples. Only the shifts and the
// transverse strata depend on the texel, never on thread scheduling.
constexpr int dimensions = 5*bounces;
using Sample = std::array<float,dimensions>;
std::array<Sample,probeSpp> sequence;

// Precompute azimuths so rotations need no trigonometry in the path loop.
struct Rotation {
    float c, s;
    explicit Rotation(float turns = 0) : c(std::cos(2*pi*turns)), s(std::sin(2*pi*turns)) {}
};
std::array<std::array<Rotation,bounces>,probeSpp> azimuth;

void initSequence() {
    constexpr int primes[] = {2,3,5,7,11,13,17,19,23,29,31,37,41,43,47};
    for (int i=0; i<probeSpp; ++i) for (int k=0; k<dimensions; ++k) {
        int base = primes[k];
        float value = 0, scale = 1.f/base;
        for (int n=i+1; n; n/=base, scale/=base) value += scale*(n%base);
        sequence[i][k] = value;
        if (k%5 == 1) azimuth[i][k/5] = Rotation(value);
    }
}

Vec direction(float r, Rotation angle, Rotation shift, int axis, float sign, bool sphere) {
    float y = sphere ? 2*r-1 : std::sqrt(1-r);
    float radius = std::sqrt(sphere ? std::max(0.f,1-y*y) : r);
    float x = radius*(angle.c*shift.c - angle.s*shift.s);
    float z = radius*(angle.c*shift.s + angle.s*shift.c);
    if (axis == X) return {y*sign,x,z};
    if (axis == Z) return {x,z,y*sign};
    return {x,y*sign,z};
}

struct Pixel { Vec rgb; float alpha; };
static_assert(sizeof(Pixel) == 16 && std::numeric_limits<float>::is_iec559);
static_assert(std::endian::native == std::endian::little);

template<bool sphere>
Pixel bake(Vec p, int index) {
    constexpr int spp = sphere ? probeSpp : floorSpp;
    p = scene.openPoint(p);
    Pcg32 rng(index);
    Vec lighting = primaryLighting<sphere>(p,rng);
    Sample shift;
    for (float& x : shift) x = rng.uniform();
    std::array<Rotation,bounces> rotate;
    for (int k=0; k<bounces; ++k) rotate[k] = Rotation(shift[5*k+1]);
    Vec sum{};
    int open = 0;
    for (int i=0; i<spp; ++i) {
        auto sample = [&](int k) {
            float x = sequence[i][k]+shift[k];
            return x >= 1 ? x-1 : x;
        };
        Vec origin = p, throughput{1,1,1};
        int axis = Y;
        float sign = 1;
        for (int bounce=0; bounce<bounces; ++bounce) {
            int k = 5*bounce;
            Vec d = direction(sample(k),azimuth[i][bounce],rotate[bounce],axis,sign,sphere && bounce == 0);
            Hit hit = trace(origin,d);
            if (!bounce && hit.distance > 1.2f) ++open;
            // Only reflected radiance here. All emission, including light
            // visible from the receiver itself, is accounted for by NEE.
            throughput = throughput*hit.rho;
            sum = sum + throughput*direct(hit,sample(k+2),sample(k+3),sample(k+4));
            origin = hit.p;
            axis = hit.axis;
            sign = hit.sign;
        }
    }
    return {lighting + sum*(1.f/spp),float(open)/spp};
}

using Material = std::array<std::uint8_t,4>;
static_assert(sizeof(Material) == 4);

// Smooth value noise in panel coordinates, with a separate integer hash
// per octave so the brush, aggregate and pitting do not share a lattice.
float noise(float x, float y, uint32_t salt) {
    int ix = int(std::floor(x)), iy = int(std::floor(y));
    auto value = [&](int dx, int dy) {
        uint32_t h = uint32_t(ix+dx)*0x9e3779b9u ^ uint32_t(iy+dy)*0x85ebca6bu ^ salt ^ seed;
        h ^= h >> 16;
        h *= 0x7feb352du;
        h ^= h >> 15;
        h *= 0x846ca68bu;
        h ^= h >> 16;
        return (h >> 8) * 0x1p-23f - 1;
    };
    auto smooth = [](float t) { return t*t*(3-2*t); };
    float u = smooth(x-ix), v = smooth(y-iy);
    return std::lerp(std::lerp(value(0,0),value(1,0),u),
                     std::lerp(value(0,1),value(1,1),u),v);
}

Material material(float x, float z) {
    // Forty panels on each axis; use world-space derivatives to account
    // for the non-square texels. Preserve a crisp two-texel beveled joint.
    float u = x/panelX, v = z/panelZ;
    float tile = noise(std::floor(u),std::floor(v),1);
    struct SampledSurface { float height, seam, grain, brush; };
    auto relief = [](float s, float t) {
        float edge = std::min(std::abs(s-std::round(s)),std::abs(t-std::round(t)));
        float seam = std::max(0.f,1-edge*18);
        float grain = noise(s*32-.5f,t*32-.5f,2);
        float brush = noise(s*3,t*32-.5f,3);
        float pits = std::max(0.f,-grain-.65f);
        float depth = .0022f*grain + .0028f*brush - .006f*pits - .012f*seam*seam;
        return SampledSurface{depth,seam,grain,brush};
    };
    constexpr float delta = .5f/32;
    float dx = (relief(u-delta,v).height-relief(u+delta,v).height)/(2*delta*panelX);
    float dz = (relief(u,v-delta).height-relief(u,v+delta).height)/(2*delta*panelZ);
    auto [depth,seam,grain,brush] = relief(u,v);
    float inv = .5f/std::sqrt(1+dx*dx+dz*dz);
    float wear = std::max(0.f,noise(1.7f*u,1.7f*v,4)+.3f*grain-.3f);
    float mask = seam*(1.30f+.20f*grain) + .45f*wear;
    float roughness = .53f+.08f*tile+.08f*grain+.06f*brush+.23f*seam-.16f*wear;
    auto byte = [](float f) { return std::uint8_t(std::clamp(f,0.f,1.f)*255+.5f); };
    return {byte(.5f+dx*inv),byte(.5f+dz*inv),byte(roughness),byte(mask)};
}

void render(std::span<Pixel> floor, std::span<Pixel> probes,
            std::span<Material> pbr, unsigned threads) {
    initSequence();
    std::atomic<int> next{0};
    std::vector<std::jthread> workers;
    workers.reserve(threads);
    for (unsigned t=0; t<threads; ++t) workers.emplace_back([&] {
        for (;;) {
            int row = next.fetch_add(1,std::memory_order_relaxed);
            if (row >= height+ny*nz) break;
            if (row < height) {
                float z = low.z + (row+.5f)/height*(high.z-low.z);
                for (int u=0; u<width; ++u) {
                    float x = low.x + (u+.5f)/width*(high.x-low.x);
                    int i = row*width+u;
                    pbr[i] = material(x,z);
                    floor[i] = bake<false>({x,.005f,z},i);
                }
            } else {
                int slice = row-height;
                float y = (slice%ny+.5f)/ny*high.y;
                float z = low.z + (slice/ny+.5f)/nz*(high.z-low.z);
                for (int u=0; u<nx; ++u) {
                    float x = low.x + (u+.5f)/nx*(high.x-low.x);
                    int i = slice*nx+u;
                    probes[i] = bake<true>({x,y,z},width*height+i);
                }
            }
        }
    });
    // jthread destruction joins the workers before next goes out of scope.
}

// SHA-256 on exactly the byte sequence written to the texture file.
std::string sha256(std::span<const std::byte> bytes) {
    constexpr uint32_t k[] = {
        0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
        0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
        0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
        0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
        0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
        0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
        0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
        0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2
    };
    uint32_t h[] = {0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,
                    0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19};
    std::vector<unsigned char> buf;
    buf.reserve(bytes.size()+72);
    for (auto b : bytes) buf.push_back(std::to_integer<unsigned char>(b));
    buf.push_back(0x80);
    while (buf.size()%64 != 56) buf.push_back(0);
    uint64_t bits = bytes.size()*8;
    for (int shift=56; shift>=0; shift-=8) buf.push_back((bits>>shift)&255);
    for (size_t offset=0; offset<buf.size(); offset+=64) {
        uint32_t w[64]{};
        for (int i=0; i<16; ++i)
            for (int j=0; j<4; ++j) w[i] = w[i]<<8 | buf[offset+4*i+j];
        for (int i=16; i<64; ++i) {
            uint32_t x = w[i-15], y = w[i-2];
            uint32_t s0 = std::rotr(x,7)^std::rotr(x,18)^(x>>3);
            uint32_t s1 = std::rotr(y,17)^std::rotr(y,19)^(y>>10);
            w[i] = w[i-16]+s0+w[i-7]+s1;
        }
        auto [a,b,c,d,e,f,g,z] = h;
        for (int i=0; i<64; ++i) {
            uint32_t t = z+(std::rotr(e,6)^std::rotr(e,11)^std::rotr(e,25))+
                         ((e&f)^(~e&g))+k[i]+w[i];
            uint32_t u = (std::rotr(a,2)^std::rotr(a,13)^std::rotr(a,22))+
                         ((a&b)^(a&c)^(b&c));
            z=g; g=f; f=e; e=d+t; d=c; c=b; b=a; a=t+u;
        }
        h[0]+=a; h[1]+=b; h[2]+=c; h[3]+=d; h[4]+=e; h[5]+=f; h[6]+=g; h[7]+=z;
    }
    std::ostringstream out;
    out << std::hex << std::setfill('0');
    for (auto word : h) out << std::setw(8) << word;
    return out.str();
}

std::string stats(std::span<const Pixel> data, const char* alpha) {
    double sum[3]{};
    Vec lo = data[0].rgb, hi = lo;
    float minA = 1, maxA = 0;
    for (auto [rgb,a] : data) {
        if (!(a >= 0 && a <= 1)) throw std::runtime_error("Invalid visibility");
        minA = std::min(minA,a);
        maxA = std::max(maxA,a);
        for (int i=0; i<3; ++i) {
            if (!std::isfinite(rgb[i]) || rgb[i] <= 0) throw std::runtime_error("Invalid radiance");
            lo[i] = std::min(lo[i],rgb[i]);
            hi[i] = std::max(hi[i],rgb[i]);
            sum[i] += rgb[i];
        }
    }
    std::ostringstream out;
    out << std::setprecision(9)
        << "{\n      \"min_rgb\": [" << lo.x << ", " << lo.y << ", " << lo.z << "],\n"
        << "      \"max_rgb\": [" << hi.x << ", " << hi.y << ", " << hi.z << "],\n"
        << "      \"mean_rgb\": [" << sum[0]/data.size() << ", " << sum[1]/data.size()
        << ", " << sum[2]/data.size() << "],\n"
        << "      \"min_" << alpha << "\": " << minA << ", \"max_" << alpha << "\": " << maxA
        << ", \"nan_count\": 0\n    }";
    return out.str();
}

void writeFile(std::string name, const void* data, size_t bytes) {
    std::ofstream out;
    out.exceptions(std::ios::badbit | std::ios::failbit);
    out.open("dashboard/assets/"+name,std::ios::binary);
    out.write(static_cast<const char*>(data),bytes);
    out.close();
}
} // namespace

int main() try {
    using Clock = std::chrono::steady_clock;
    auto start = Clock::now();
    unsigned threads = std::max(1u,std::thread::hardware_concurrency());
    std::vector<Pixel> floor(width*height), probes(nx*ny*nz);
    std::vector<Material> pbr(width*height);
    render(floor,probes,pbr,threads);
    auto surface = std::as_bytes(std::span(pbr));
    auto pbrHash = sha256(surface);
    writeFile("bay_floor_pbr.bin",surface.data(),surface.size());
    auto floorStats = stats(floor,"ao"), probeStats = stats(probes,"vis");
    auto pixels = std::as_bytes(std::span(floor)), cells = std::as_bytes(std::span(probes));
    auto floorHash = sha256(pixels), probeHash = sha256(cells);
    writeFile("bay_lightmap.bin",pixels.data(),pixels.size());
    writeFile("bay_probes.bin",cells.data(),cells.size());
    double ms = std::chrono::duration<double,std::milli>(Clock::now()-start).count();
    std::ostringstream meta;
    meta << std::fixed << std::setprecision(2) << R"({
  "generator": "tools/bake_gi.cpp",
  "seed": )" << seed << R"(,
  "bounces": )" << bounces << R"(,
  "bay_bounds": {
    "min": [-30, 0, -20], "max": [30, 14, 20], "size": [60, 14, 40]
  },
  "lightmap": {
    "file": "bay_lightmap.bin",
    "width": )" << width << R"(, "height": )" << height << R"(,
    "channels": 4, "format": "RGBA32F",
    "bytes": )" << pixels.size() << R"(,
    "samples_per_texel": )" << floorSpp << R"(,
    "irradiance_convention": "E_over_pi_linear_hdr",
    "alpha_channel": "hemispheric_ao",
    "uv_mapping": "u=(x+30)/60, v=(z+20)/40",
    "stats": )" << floorStats << R"(,
    "sha256": ")" << floorHash << R"("
  },
  "floor_pbr": {
    "file": "bay_floor_pbr.bin",
    "width": )" << width << R"(, "height": )" << height << R"(,
    "channels": 4, "format": "RGBA8",
    "bytes": )" << surface.size() << R"(,
    "uv_mapping": "u=(x+30)/60, v=(z+20)/40",
    "normal_xy": "RG * 2 - 1; tangent +X, bitangent +Z",
    "roughness": "B", "seam_wear": "A",
    "panel_m": [1.5, 1.0],
    "sha256": ")" << pbrHash << R"("
  },
  "probes": {
    "file": "bay_probes.bin",
    "dims": [)" << nx << ", " << ny << ", " << nz << R"(],
    "channels": 4, "format": "RGBA32F",
    "layout": "((z * ny + y) * nx + x) * 4",
    "bytes": )" << cells.size() << R"(,
    "samples_per_probe": )" << probeSpp << R"(,
    "uvw_mapping": "u=(x+30)/60, v=y/14, w=(z+20)/40",
    "stats": )" << probeStats << R"(,
    "sha256": ")" << probeHash << R"("
  }
}
)";
    auto json = meta.str();
    writeFile("gi_meta.json",json.data(),json.size());
    std::cout << json;
    std::cerr << "Baked with " << threads << " threads in " << ms << " ms" << std::endl;
} catch (const std::exception& e) {
    std::cerr << "Bake failed: " << e.what() << '\n';
    return 1;
}
