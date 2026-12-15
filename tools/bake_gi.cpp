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
constexpr int floorSpp = 192, probeSpp = 1024, bounces = 3;
static_assert(floorSpp <= probeSpp);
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
constexpr float panelX = 3.f, panelZ = 2.f;
constexpr int materialSize = 1024, envW = 256, envH = 128;
constexpr Vec asphalt{.102f,.092f,.079f}, titanium{.17f,.21f,.24f};
constexpr Vec lampColor{.74f,.88f,1.f};
float sat(float a) { return std::clamp(a,0.f,1.f); }
float fade(float a) { a = sat(a); return a*a*(3.f-2.f*a); }
float dot(Vec a, Vec b) { return a.x*b.x+a.y*b.y+a.z*b.z; }
Vec unit(Vec v) { return v*(1.f/std::sqrt(dot(v,v))); }
Vec blend(Vec a, Vec b, float t) { return a+(b-a)*t; }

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
struct Lamp { Vec p, axis; };

// Match boundary() in the renderer: one plinth every five metres,
// with a floodlight at each corner and each side's midpoint.
struct Scene {
    struct Group { Box bounds; int first, last; };
    std::array<Group,4> groups{};
    std::array<Box,88> solids{};
    std::array<Lamp,8> lamps{};
    Scene() {
        int count=0, g=0, l=0;
        for (int axis : {X,Z}) for (float side : {-1.f,1.f}) {
            int along = axis == X ? Z : X;
            Vec center{};
            center[axis] = side*high[axis];
            Vec extent{31,14,21};
            extent[axis] = 1;
            auto& group = groups[g++];
            group = {{center-extent,center+extent,{}},count,count};
            for (float u=-high[along]; u<high[along]; u+=5) {
                center[along] = -side*u;
                bool tower = u == 0 || u == -high[along];
                // The two wall pairs run in opposite winding directions.
                if (axis == X) center[along] *= -1;
                auto box = [&](float half, float bottom, float top, float depth, Vec rho) {
                    Vec radius{half,0,half};
                    radius[axis] = depth;
                    solids.at(count++) = {center-radius+Vec{0,bottom,0}, center+radius+Vec{0,top,0},rho};
                };
                box(.305f,0,.48f,.305f,asphalt);
                float w = tower ? .22f : .16f;
                box(w,.48f,tower ? 13.4f : 2.2f,w,titanium);
                if (!tower) continue;
                box(.875f,13.4f,13.94f,.42f,asphalt);
                Vec aim{-.49f*center.x/high.x,-1,-.49f*center.z/high.z};
                lamps.at(l++) = {center+Vec{0,13.36f,0}+Vec{aim.x,0,aim.z}*.64f,unit(aim)};
            }
            group.last = count;
        }
    }

    Vec openPoint(Vec p) const {
        for (const auto& group : groups) {
            if (p.x < group.bounds.lo.x || p.x > group.bounds.hi.x ||
                p.z < group.bounds.lo.z || p.z > group.bounds.hi.z) continue;
            for (int i=group.first; i<group.last; ++i) {
                const Box& b = solids[i];
                if (p.x < b.lo.x || p.x > b.hi.x || p.y < b.lo.y || p.y > b.hi.y ||
                    p.z < b.lo.z || p.z > b.hi.z) continue;
                int a = std::abs(p.x)>29 ? X : Z;
                p[a] = p[a]>0 ? b.lo[a]-.002f : b.hi[a]+.002f;
            }
        }
        return p;
    }
};
const Scene scene;

struct Ray {
    Vec p, inv;
    explicit Ray(Vec o, Vec d) : p(o), inv{
        1/(d.x == 0 ? 1e-20f : d.x), 1/(d.y == 0 ? 1e-20f : d.y),
        1/(d.z == 0 ? 1e-20f : d.z)} {}

    float entry(const Box& b) const {
        Vec a = (b.lo-p)*inv, c = (b.hi-p)*inv;
        float near = std::max(std::min(a.x,c.x),std::max(std::min(a.y,c.y),std::min(a.z,c.z)));
        float far = std::min(std::max(a.x,c.x),std::min(std::max(a.y,c.y),std::max(a.z,c.z)));
        return near <= far && far > 0 ? near : 1e30f;
    }

    int intersect(float& t) const {
        int id = -1;
        for (auto& group : scene.groups) {
            if (entry(group.bounds) >= t) continue;
            for (int i=group.first; i<group.last; ++i) {
                float v = entry(scene.solids[i]);
                if (v>0 && v<t) { t=v; id=i; }
            }
        }
        return id;
    }
};

struct Hit { Vec p, rho; float distance, sign; int axis; };
Hit trace(Vec p, Vec d) {
    Ray ray(p,d);
    float t = d.y<0 ? -p.y*ray.inv.y : 1e6f;
    Vec q = p+d*t;
    if (std::abs(q.x)>high.x || std::abs(q.z)>high.z) t=1e6f;
    int id = ray.intersect(t);
    if (id<0) return {{q.x,epsilon,q.z},asphalt,t,1,Y};
    const Box& b = scene.solids[id];
    Vec a = (b.lo-p)*ray.inv, c = (b.hi-p)*ray.inv;
    int axis = X;
    for (int k : {Y,Z}) if (std::min(a[k],c[k])>std::min(a[axis],c[axis])) axis=k;
    float sign = d[axis]<0 ? 1.f : -1.f;
    q = p+d*t;
    q[axis] = (sign>0 ? b.hi[axis] : b.lo[axis])+sign*epsilon;
    return {q,b.rho,t,sign,axis};
}

// Explicit next-event estimation keeps small bright fixtures out of the
// random sky samples. Integrate all eight narrow, inward-canted lobes.
Vec direct(Vec p, int axis, float sign, bool sphere) {
    float sum=0;
    for (const auto& lamp : scene.lamps) {
        Vec d = lamp.p-p;
        float r2=dot(d,d), invR=1/std::sqrt(std::max(.001f,r2));
        float cosTheta = sphere ? .25f : d[axis]*sign*invR;
        float spot = fade((-dot(d,lamp.axis)*invR-.77f)*4.6f);
        if (cosTheta<=0 || spot<=0) continue;
        float t = .9999f;
        if (Ray(p,d).intersect(t)<0) sum+=cosTheta*spot*spot*380.f/(pi*(r2+.8f));
    }
    return lampColor*sum;
}

// Randomly shifted low-discrepancy samples. Only the shifts depend on the texel, never on thread scheduling.
constexpr int dimensions = 2*(bounces+1);
using Sample = std::array<float,dimensions>;
std::array<Sample,probeSpp> sequence;

// Precompute azimuths so rotations need no trigonometry in the path loop.
struct Rotation {
    float c, s;
    explicit Rotation(float turns = 0) : c(std::cos(2*pi*turns)), s(std::sin(2*pi*turns)) {}
};
std::array<std::array<Rotation,bounces+1>,probeSpp> azimuth;

void initSequence() {
    constexpr int primes[] = {2,3,5,7,11,13,17,19};
    for (int i=0; i<probeSpp; ++i) for (int k=0; k<dimensions; ++k) {
        int base = primes[k];
        float value = 0, scale = 1.f/base;
        for (int n=i+1; n; n/=base, scale/=base) value += scale*(n%base);
        sequence[i][k] = value;
        if (k%2 == 1) azimuth[i][k/2] = Rotation(value);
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

// Equirectangular, +Y up. Keep the sky-only buffer for path escapes:
// tower light is sampled explicitly, and must not be integrated twice.
std::array<Vec,envW*envH> dome;
Vec skyIrradiance{};
Vec skyLookup(Vec d) {
    int x = int((.5f+std::atan2(d.z,d.x)/(2*pi))*envW) % envW;
    int y = int((.5f+std::asin(std::clamp(d.y,-1.f,1.f))/pi)*envH);
    return dome[std::clamp(y,0,envH-1)*envW+x];
}

float volumeNoise(Vec p, uint32_t seed3) {
    int layer = int(std::floor(p.y));
    auto slice = [&](int y) { return noise(p.x,p.z,seed3+uint32_t(y)*2654435761u); };
    return std::lerp(slice(layer),slice(layer+1),fade(p.y-layer));
}
float cloud(Vec p, int layer) {
    float h = p.y;
    p.x += .54f*noise(p.x*.71f,p.z*.71f,13);
    p.z += .49f*noise(p.x*.66f,p.z*.66f,14);
    float density = -.09f-.58f*(2*h-1)*(2*h-1);
    float amplitude = .68f;
    for (int i=0; i<5; ++i) {
        density += amplitude*volumeNoise(p,31+layer*7+i);
        p = {1.76f*p.x-1.09f*p.z,2.04f*p.y,1.09f*p.x+1.76f*p.z};
        amplitude *= .53f;
    }
    return fade((density+.21f)*2.5f);
}

Vec atmosphere(Vec d) {
    // A downward ray escaping the finite deck sees the lower cloud bank.
    if (d.y<0) return blend({.31f,.42f,.62f},{.074f,.113f,.19f},fade(-d.y*2));
    const Vec sun = unit({.79f,.068f,.61f}), moon = unit({-2.4f,7,-1.8f});
    float mu = dot(d,sun), h = d.y;
    // Optical depth of a curved, thin atmosphere, in vertical columns.
    float air = 1/std::sqrt(h*h+.003f);
    Vec optical = Vec{.048f,.106f,.21f}*air;
    Vec trans{std::exp(-optical.x),std::exp(-optical.y),std::exp(-optical.z)};
    float rayleigh = .75f*(1+mu*mu);
    constexpr float g = .78f;
    float mie = (1-g*g)/std::pow(1+g*g-2*g*mu,1.5f);
    Vec warm{1,.37f,.113f};
    Vec sky = (Vec{1,1,1}-trans)*(rayleigh*.31f) + Vec{.016f,.046f,.101f};
    sky = sky + warm*((.065f*mie+.46f)*std::exp(-h*5.f));
    sky = sky + warm*(7*std::exp(410*(mu-1))+12*fade((mu-.99986f)/.00008f));
    sky = sky + lampColor*(1.35f*std::exp(22*(dot(d,moon)-1)));
    Vec scatter{};
    float through = 1;
    for (int layer=0; layer<2; ++layer) {
        for (int j=0; j<12 && through>.005f; ++j) {
            float f = (j+.5f)/12, dist = (1.25f+layer*1.6f+.52f*f)/(h+.12f);
            Vec q{d.x*dist,f,d.z*dist};
            float rho = cloud(q,layer);
            if (rho<=0) continue;
            float light = std::exp(-2.8f*cloud(q+sun*.21f,layer));
            Vec source = Vec{.054f,.083f,.15f} + lampColor*(f*f*.37f);
            source = source + warm*(light*(.16f+.075f*mie));
            float opacity = 1-std::exp(-rho*.24f/(.32f+h));
            scatter = scatter + source*(through*opacity);
            through *= 1-opacity;
        }
    }
    return blend(sky,scatter+sky*through,fade(h*12));
}

void environment(std::span<Pixel> env) {
    Vec integral{};
    for (int y=0; y<envH; ++y) for (int x=0; x<envW; ++x) {
        float phi = ((x+.5f)/envW-.5f)*2*pi, theta = ((y+.5f)/envH-.5f)*pi;
        Vec d{std::cos(theta)*std::cos(phi),std::sin(theta),std::cos(theta)*std::sin(phi)};
        Vec color = atmosphere(d);
        dome[y*envW+x] = color;
        if (d.y<0) color = blend(color,asphalt*.42f,fade(-d.y*28));
        // Exact projected solid angle of this lat-long cell on a horizontal plane.
        if (d.y>0) integral = integral + color*(std::sin(2*theta)*std::sin(pi/envH)/envW);
        for (const auto& lamp : scene.lamps) {
            Vec delta = d-unit(lamp.p-Vec{0,1,0});
            float r = dot(delta,delta)+2*delta.y*delta.y;
            color = color + lampColor*(22*std::exp(-1200*r)+1.8f*std::exp(-140*r));
        }
        env[y*envW+x] = {color,1};
    }
    skyIrradiance = integral;
}

template<bool sphere>
Pixel bake(Vec p, int index) {
    constexpr int spp = sphere ? probeSpp : floorSpp;
    p = scene.openPoint(p);
    Pcg32 rng(index);
    Sample shift;
    for (float& x : shift) x = rng.uniform();
    std::array<Rotation,bounces+1> rotate;
    for (int k=0; k<=bounces; ++k) rotate[k] = Rotation(shift[2*k+1]);
    Vec sum{};
    float open = 0;
    for (int i=0; i<spp; ++i) {
        Vec origin = p, throughput{1,1,1};
        int axis = Y;
        float sign = 1;
        // First ray measures incident radiance, then up to three diffuse
        // reflections. Cosine PDFs cancel the Lambertian cosine / pi.
        for (int bounce=0; bounce<=bounces; ++bounce) {
            int k = 2*bounce;
            float u = sequence[i][k]+shift[k];
            Vec d = direction(u>=1 ? u-1 : u,azimuth[i][bounce],rotate[bounce],axis,sign,sphere && bounce == 0);
            Hit hit = trace(origin,d);
            if (!bounce) open += fade(hit.distance/1.35f);
            // Control variate: integrate the unoccluded dome once. Only
            // sample the difference on paths blocked by architecture.
            if constexpr (!sphere) {
                if (!bounce) {
                    if (hit.distance>1e5f) break;
                    sum = sum - skyLookup(d);
                }
            }
            if (hit.distance>1e5f) {
                sum = sum + throughput*skyLookup(d);
                break;
            }
            if (bounce==bounces) break;
            throughput = throughput*hit.rho;
            origin = hit.p;
            axis = hit.axis;
            sign = hit.sign;
            sum = sum + throughput*direct(origin,axis,sign,false);
        }
    }
    Vec lighting = direct(p,Y,1,sphere)+sum*(1.f/spp);
    if constexpr (!sphere) lighting = lighting + skyIrradiance;
    return {lighting,open/spp};
}

Material material(float x, float z) {
    // Everything below is in metres; normals use independent world-space
    // derivatives rather than assuming a square texel on the 3:2 deck.
    auto edge = [](float s, float pitch) { return std::abs(s-pitch*std::round(s/pitch)); };
    auto relief = [&](float s, float t) {
        float u=.8f*s+.6f*t, v=.8f*t-.6f*s;
        float stone = noise(s*7,t*7,2)*.38f + noise(16*u,16*v,3)*.64f
                    + noise(31*s,31*t,4)*.48f;
        float brush = noise(2.2f*s,23*t,5);
        float joint = fade(1-std::min(edge(s,panelX),edge(t,panelZ))/.05f);
        return .004f*stone+.0016f*brush-.007f*joint-.004f*fade((-stone-.43f)*3);
    };
    constexpr float delta = .018f;
    float dx = (relief(x-delta,z)-relief(x+delta,z))/(2*delta);
    float dz = (relief(x,z-delta)-relief(x,z+delta))/(2*delta);
    float inv = .5f/std::sqrt(1+dx*dx+dz*dz);

    float grain = noise(x*19,z*24,6);
    float warp = noise(x*.68f,z*.68f,7);
    float grade = noise(.31f*x+.27f*warp,.32f*z,8)+.51f*noise(x*.85f,z*.91f,9)
                + .24f*noise(2.7f*x,2.7f*z,10)+.11f*noise(8*x,8*z,11);
    float ex=edge(x,panelX), ez=edge(z,panelZ);
    float seam = fade(1-std::min(ex,ez)/.054f);
    float fault = noise(.46f*x,.46f*z,12)+.12f*noise(x*3,z*3,13)+.04f*grain;
    float crack = fade(1-std::abs(fault)*24)*fade(3*warp);
    float skid=0;
    for (int i=0; i<4; ++i) {
        float u=x-3.9f*i+6, v=z+2.6f*i-4;
        float radius=std::sqrt(u*u+v*v);
        float track=std::abs(std::abs(radius-6.5f-i*1.8f)-.29f);
        skid += fade((.11f-track)*19)*fade(1.1f*warp+.44f+.24f*grain);
    }
    // Packed B: rougher high spots drain first. Low spots are smoother
    // under traffic and flood together when the shader raises the waterline.
    float rough=.59f+.17f*grade+.054f*grain+.09f*seam-.051f*skid;
    float wear=std::min(.8f,.44f*seam+.49f*crack+.38f*skid+.13f*std::abs(grain));
    if (ex<.165f && ez<.145f) {
        float bx=ex-.102f, bz=ez-.082f;
        float bolt=fade((.044f-std::sqrt(bx*bx+bz*bz))/.029f);
        wear=.86f+.14f*bolt;
        rough=.32f+.1f*grain+.28f*bolt;
        inv*=.25f;
    }
    auto byte = [](float f) { return std::uint8_t(sat(f)*255+.5f); };
    return {byte(.5f+dx*inv),byte(.5f+dz*inv),byte(rough),byte(wear)};
}

void render(std::span<Pixel> floor, std::span<Pixel> probes,
            std::span<Material> pbr, std::span<Pixel> env, unsigned threads) {
    environment(env);
    initSequence();
    std::atomic<int> next{0};
    std::vector<std::jthread> workers;
    workers.reserve(threads);
    for (unsigned t=0; t<threads; ++t) workers.emplace_back([&] {
        for (;;) {
            int row = next.fetch_add(1,std::memory_order_relaxed);
            if (row >= height+ny*nz+materialSize) break;
            if (row >= height+ny*nz) {
                int v = row-height-ny*nz;
                float z = low.z+(v+.5f)/materialSize*(high.z-low.z);
                for (int u=0; u<materialSize; ++u) {
                    float x = low.x+(u+.5f)/materialSize*(high.x-low.x);
                    pbr[v*materialSize+u] = material(x,z);
                }
                continue;
            }
            if (row < height) {
                float z = low.z + (row+.5f)/height*(high.z-low.z);
                for (int u=0; u<width; ++u) {
                    float x = low.x + (u+.5f)/width*(high.x-low.x);
                    int i = row*width+u;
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
        << ", \"nan_count\": 0, \"inf_count\": 0\n    }";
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
    std::vector<Material> pbr(materialSize*materialSize);
    std::vector<Pixel> env(envW*envH);
    render(floor,probes,pbr,env,threads);
    auto floorStats = stats(floor,"ao"), probeStats = stats(probes,"vis");
    auto envStats = stats(env,"alpha");
    auto panorama = std::as_bytes(std::span(env));
    auto envHash = sha256(panorama);
    writeFile("bay_env_ibl.bin",panorama.data(),panorama.size());
    auto surface = std::as_bytes(std::span(pbr));
    auto pbrHash = sha256(surface);
    writeFile("bay_floor_pbr.bin",surface.data(),surface.size());
    auto pixels = std::as_bytes(std::span(floor)), cells = std::as_bytes(std::span(probes));
    auto floorHash = sha256(pixels), probeHash = sha256(cells);
    writeFile("bay_lightmap.bin",pixels.data(),pixels.size());
    writeFile("bay_probes.bin",cells.data(),cells.size());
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
    "width": )" << materialSize << R"(, "height": )" << materialSize << R"(,
    "channels": 4, "format": "RGBA8",
    "bytes": )" << surface.size() << R"(,
    "uv_mapping": "u=(x+30)/60, v=(z+20)/40",
    "normal_xy": "RG * 2 - 1; tangent +X, bitangent +Z",
    "roughness": "B", "seam_wear": "A",
    "puddle_mask": "low B floods first; exclude bolt plates above A=0.83",
    "panel_m": [)" << panelX << ", " << panelZ << R"(],
    "stats": {"nan_count": 0, "inf_count": 0},
    "sha256": ")" << pbrHash << R"("
  },
  "env_ibl": {
    "file": "bay_env_ibl.bin",
    "width": )" << envW << R"(, "height": )" << envH << R"(,
    "channels": 4, "format": "RGBA32F",
    "bytes": )" << panorama.size() << R"(,
    "projection": "equirectangular_linear_hdr",
    "uv_mapping": "u=0.5+atan2(z,x)/(2*pi), v=0.5+asin(y)/pi",
    "stats": )" << envStats << R"(,
    "sha256": ")" << envHash << R"("
  },
  "probes": {
    "file": "bay_probes.bin",
    "dims": [)" << nx << ", " << ny << ", " << nz << R"(],
    "channels": 4, "format": "RGBA32F",
    "layout": "((z * ny + y) * nx + x) * 4",
    "bytes": )" << cells.size() << R"(,
    "samples_per_probe": )" << probeSpp << R"(,
    "irradiance_convention": "spherical_mean_linear_hdr",
    "uvw_mapping": "u=(x+30)/60, v=y/14, w=(z+20)/40",
    "stats": )" << probeStats << R"(,
    "sha256": ")" << probeHash << R"("
  }
}
)";
    auto json = meta.str();
    writeFile("gi_meta.json",json.data(),json.size());
    double ms = std::chrono::duration<double,std::milli>(Clock::now()-start).count();
    std::cout << json;
    std::cerr << "Baked with " << threads << " threads in " << ms << " ms" << std::endl;
} catch (const std::exception& e) {
    std::cerr << "Bake failed: " << e.what() << '\n';
    return 1;
}
