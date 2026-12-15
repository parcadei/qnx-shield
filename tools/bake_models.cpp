// clang++ -std=c++20 -O3 -Wall -Wextra -Werror tools/bake_models.cpp -o tools/bake_models
// Run from the repository root. Coordinates are part-local, +Y up, +Z forward.
#include "bake_sha256.hpp"
#include "../include/shield_protocol.h"
#include <algorithm>
#include <cmath>
#include <compare>
#include <fstream>
#include <iostream>
#include <map>
#include <numbers>
#include <stdexcept>
#include <vector>

namespace {
constexpr double pi = std::numbers::pi, tau = 2 * pi;
struct V {
    double x, y, z;
    V operator+(V b) const { return {x + b.x, y + b.y, z + b.z}; }
    V operator-(V b) const { return {x - b.x, y - b.y, z - b.z}; }
    V operator*(double k) const { return {x * k, y * k, z * k}; }
};
constexpr V X{1, 0, 0}, Y{0, 1, 0}, Z{0, 0, 1}, O{};
double dot(V a, V b) { return a.x * b.x + a.y * b.y + a.z * b.z; }
V cross(V a, V b) { return {a.y * b.z - a.z * b.y, a.z * b.x - a.x * b.z, a.x * b.y - a.y * b.x}; }
V unit(V a) {
    double l = sqrt(dot(a, a));
    if (!(l > 1e-10))
        throw std::runtime_error("degenerate direction");
    return a * (1 / l);
}
struct Material {
    V color;
    double rough, metal, light = 0;
    int type = 0;
};
constexpr Material pearl{{.64, .71, .78}, .26, .66, 0, 5}, gunmetal{{.084, .117, .155}, .29, .76, 0, 5},
    carbon{{.027, .036, .047}, .36, .37, 0, 13}, rubber{{.013, .016, .019}, .76, .02},
    tread{{.022, .026, .031}, .68, .03}, well{{.006, .009, .014}, .62, .14},
    titanium{{.29, .34, .39}, .32, .85, 0, 9}, alloy{{.63, .69, .74}, .2, .91, 0, 9},
    copper{{.76, .23, .067}, .27, .84, 0, 9}, orange{{.92, .067, .009}, .28, .38, 0, 5},
    window{{.005, .018, .028}, .125, .0, 0, 17}, optic{{.002, .009, .019}, .10, .0, 0, 7},
    signal{{.03, 1, .57}, .26, 0, 2.25, 16}, led{{.63, .86, 1}, .21, 0, 4}, tail{{1, .026, .007}, .25, 0, 3.2},
    amber{{1, .29, .013}, .25, 0, 2.5}, blur{{.13, .84, .75}, .4, 0, 0, 12};

struct Vertex {
    int16_t p[3];
    int8_t n[3];
    uint8_t color[3], surface[4];
    auto operator<=>(const Vertex &) const = default;
};
static_assert(sizeof(Vertex) == 16 && std::endian::native == std::endian::little);
struct Part {
    std::string name;
    V pivot;
    size_t first, indexCount, vertexStart;
};
struct Mesh {
    std::map<Vertex, uint16_t> lookup;
    std::vector<Vertex> vertices;
    std::vector<uint16_t> indices;
    std::vector<Part> parts;
    void part(std::string name, V pivot = O) {
        lookup.clear();
        parts.push_back({name, pivot, indices.size(), 0, vertices.size()});
    }
    uint16_t vertex(V p, V n, Material m) {
        auto sn = [](double x) {
            if (!(std::abs(x) <= 1))
                throw std::runtime_error("outside snorm");
            return int16_t(lround(x * 32767));
        };
        auto norm = [](double x) { return int8_t(lround(x * 127)); };
        auto byte = [](double x) { return uint8_t(lround(x * 255)); };
        n = unit(n);
        Vertex v{{sn(p.x), sn(p.y), sn(p.z)},
                 {norm(n.x), norm(n.y), norm(n.z)},
                 {byte(m.color.x), byte(m.color.y), byte(m.color.z)},
                 {byte(m.rough), byte(m.metal), uint8_t(lround(m.light * 32)), uint8_t(m.type + 32)}};
        if (vertices.size() >= 65536)
            throw std::runtime_error("index overflow");
        auto [it, added] = lookup.try_emplace(v, uint16_t(vertices.size()));
        if (added)
            vertices.push_back(v);
        return it->second;
    }
    void triangle(uint16_t a, uint16_t b, uint16_t c, bool flip) {
        if (flip)
            std::swap(b, c);
        indices.insert(indices.end(), {a, b, c});
        parts.back().indexCount += 3;
    }
    // Exact farthest tip over a full revolution, after snorm quantization.
    // This includes camber and sweep, not just the nominal disc radius.
    double sweptRadius() const {
        double radius = 0;
        for (const auto &part : parts) {
            auto [x, y, z] = part.pivot;
            for (size_t i = part.first; i < part.first + part.indexCount; i++) {
                const auto &p = vertices[indices[i]].p;
                double reach = std::hypot(x, z) + std::hypot(p[0], p[2]) / 32767.;
                radius = std::max(radius, std::hypot(reach, y + p[1] / 32767.));
            }
        }
        return radius;
    }
    // Horizontal support of the quantized rover over suspension travel.
    // Steering + spin preserve distance to the hub; lidar turns about Y.
    double roverRadius() const {
        double radius = 0;
        for (const auto &part : parts) {
            const bool wheel = part.name.starts_with("wheel") || part.name.starts_with("hub");
            auto [x, y, z] = part.pivot;
            for (size_t i = part.first; i < part.first + part.indexCount; i++) {
                const auto &p = vertices[indices[i]].p;
                double reach = std::hypot(p[0], p[2]) / 32767.;
                double height = p[1] / 32767.;
                // sin(combined tilt) <= hypot(.045 pitch, .054 roll).
                reach = wheel ? std::hypot(reach, height) : reach + .071 * std::abs(y + height - .223);
                radius = std::max(radius, std::hypot(x, z) + reach);
            }
        }
        return radius;
    }
    void write(std::string name, std::ostream &meta, double scale) const {
        if (indices.size() / 3 > (name == "rover" ? 14000 : 12000))
            throw std::runtime_error("triangle budget exceeded");
        std::string file = name + "_hq.bin";
        auto bytes = std::as_bytes(std::span(vertices)), ix = std::as_bytes(std::span(indices));
        std::vector<std::byte> blob(bytes.begin(), bytes.end());
        blob.insert(blob.end(), ix.begin(), ix.end());
        std::ofstream out;
        out.exceptions(std::ios::failbit | std::ios::badbit);
        out.open("dashboard/assets/" + file, std::ios::binary);
        out.write(reinterpret_cast<const char *>(blob.data()), blob.size());
        out.close();
        std::cout << name << ": " << indices.size() / 3 << " triangles, " << vertices.size() << " vertices, "
                  << blob.size() << " bytes\n";
        meta << "  \"" << name << "\": {\n    \"file\": \"" << file << "\", \"sha256\": \""
             << bake::sha256(blob) << "\",\n"
             << "    \"metersPerUnit\": " << std::setprecision(12) << scale
             << ", \"vertexCount\": " << vertices.size() << ", \"indexOffset\": " << bytes.size()
             << ", \"indexCount\": " << indices.size() << ", \"triangles\": " << indices.size() / 3
             << ",\n    \"parts\": {\n";
        for (auto &part : parts) {
            auto [x, y, z] = part.pivot;
            if (&part != &parts.front())
                meta << ",\n";
            meta << "      \"" << part.name << "\": {\"pivot\": [" << x << ", " << y << ", " << z
                 << "], \"vertexOffset\": " << part.vertexStart * sizeof(Vertex)
                 << ", \"indexOffset\": " << bytes.size() + part.first * sizeof(uint16_t)
                 << ", \"indexCount\": " << part.indexCount << ", \"triangles\": " << part.indexCount / 3
                 << "}";
        }
        meta << "\n    }\n  }";
    }
} mesh;

// Orient mirrored surfaces by their exterior normals. Split normals at edges,
// share quantized vertices over continuous patches.
void patch(V a, V b, V c, V d, Material m, V na, V nb, V nc, V nd) {
    auto i = mesh.vertex(a, na, m), j = mesh.vertex(b, nb, m), k = mesh.vertex(c, nc, m),
         l = mesh.vertex(d, nd, m);
    mesh.triangle(i, j, k, dot(cross(b - a, c - a), na + nb + nc) < 0);
    mesh.triangle(i, k, l, dot(cross(c - a, d - a), na + nc + nd) < 0);
}
void face(V a, V b, V c, V d, Material m, V outside) {
    V n = unit(cross(c - a, d - b));
    if (dot(n, outside) < 0)
        n = n * (-1);
    patch(a, b, c, d, m, n, n, n, n);
}
void cap(V a, V b, V c, Material m, V n) {
    auto i = mesh.vertex(a, n, m), j = mesh.vertex(b, n, m), k = mesh.vertex(c, n, m);
    mesh.triangle(i, j, k, dot(cross(b - a, c - a), n) < 0);
}
void beam(V a, V b, V width, V depth, Material m, double taper = 1) {
    V v = b - a;
    for (double s : {-1., 1.}) {
        V w = width * s, d = depth * s;
        face(a + w - d, a + w + d, b + (w + d) * taper, b + (w - d) * taper, m, w);
        face(a - w + d, a + w + d, b + (w + d) * taper, b + (d - w) * taper, m, d);
        V p = s > 0 ? b : a;
        double k = s > 0 ? taper : 1;
        face(p - (w + d) * k, p + (w - d) * k, p + (w + d) * k, p + (d - w) * k, m, v * s);
    }
}
void box(V p, V size, Material m) {
    beam(p - Y * (size.y / 2), p + Y * (size.y / 2), X * (size.x / 2), Z * (size.z / 2), m);
}
struct Section {
    double y, w, d, r, z = 0;
};
// Rounded-rectangle coachwork stations: radial normals at each corner,
// separate tangent planes across the shoulder and sill breaks.
void loft(double x, std::initializer_list<Section> sections, Material m, int steps = 3, bool closed = true) {
    auto point = [&](Section s, int i) {
        int q = i / (steps + 1);
        double a = (q + double(i % (steps + 1)) / steps) * pi * .5;
        V n{cos(a), 0, sin(a)};
        V p{x + ((q == 0 || q == 3) ? 1 : -1) * (s.w - s.r), s.y, s.z + (q < 2 ? 1 : -1) * (s.d - s.r)};
        return std::pair{p + n * s.r, n};
    };
    int count = 4 * (steps + 1);
    auto lo = *sections.begin();
    for (auto it = sections.begin() + 1; it != sections.end(); ++it) {
        Section hi = *it;
        for (int i = 0; i < count; i++) {
            int j = (i + 1) % count;
            auto [a, u] = point(lo, i);
            auto [b, v] = point(lo, j);
            V c = point(hi, j).first, d = point(hi, i).first;
            u = u - Y * (dot(u, d - a) / (hi.y - lo.y));
            v = v - Y * (dot(v, c - b) / (hi.y - lo.y));
            patch(a, b, c, d, m, u, v, v, u);
            if (closed && it == sections.begin() + 1)
                cap({x, lo.y, lo.z}, b, a, m, Y * (-1));
            if (closed && it + 1 == sections.end())
                cap({x, hi.y, hi.z}, c, d, m, Y);
        }
        lo = hi;
    }
}
struct Profile {
    double h, r;
};
// Axisymmetric lathe. Profile proceeds from inner end to outer end.
// Descending heights form the inside of an open barrel or recessed lens.
void turn(V p, V axis, std::initializer_list<Profile> profile, Material m, int count = 20, bool closed = true) {
    axis = unit(axis);
    V u = unit(cross(axis, std::abs(axis.y) < .9 ? Y : X)), v = cross(axis, u);
    auto radial = [&](int i) { return u * cos(tau * i / count) + v * sin(tau * i / count); };
    auto lo = *profile.begin();
    for (auto it = profile.begin() + 1; it != profile.end(); ++it) {
        auto hi = *it;
        for (int i = 0; i < count; i++) {
            V a = radial(i), b = radial(i + 1), l = p + axis * lo.h, h = p + axis * hi.h;
            V na = a * (hi.h - lo.h) + axis * (lo.r - hi.r), nb = b * (hi.h - lo.h) + axis * (lo.r - hi.r);
            patch(l + a * lo.r, l + b * lo.r, h + b * hi.r, h + a * hi.r, m, na, nb, nb, na);
            if (closed && it == profile.begin() + 1)
                cap(l, l + a * lo.r, l + b * lo.r, m, axis * (-1));
            if (closed && it + 1 == profile.end())
                cap(h, h + a * hi.r, h + b * hi.r, m, axis);
        }
        lo = hi;
    }
}
void tube(V a, V b, double r, Material m, int n = 8, bool ends = true) {
    V d = b - a;
    turn(a, d, {{0, r}, {sqrt(dot(d, d)), r}}, m, n, ends);
}
void lens(V p, double r, int n) {
    turn(p, Z, {{0, r}, {r * .4, r}, {r * .52, r * .87}, {r * .52, r * .74}, {r * .35, r * .7}}, titanium, n,
         false);
    turn(p, Z, {{r * .29, r * .71}, {r * .38, r * .63}, {r * .43, r * .36}}, optic, n);
}
V radial(double a) { return {0, cos(a), sin(a)}; }
void wheel(double side) {
    V axis = X * side;
    turn(O, axis,
         {{-.088, .142},
          {-.094, .178},
          {-.086, .198},
          {-.066, .211},
          {.066, .211},
          {.086, .198},
          {.094, .179},
          {.091, .155},
          {.084, .142}},
         rubber, 32, false);
    // Two staggered rows of swept shoulder blocks, with open drainage channels.
    for (double s : {-1., 1.})
        for (int i = 0; i < 24; i++) {
            double a = (i + s * .14) * tau / 24;
            auto block = [&](double h, double angle, double r) { return X * (h * s) + radial(a + angle) * r; };
            V a0 = block(.004, 0, .223), b = block(.004, .19, .223), c = block(.078, .11, .214),
              d = block(.078, -.09, .214);
            V e = block(.004, 0, .207), f = block(.004, .19, .207), g = block(.087, .11, .194),
              h = block(.087, -.09, .194);
            V t = radial(a + pi / 2);
            face(a0, b, c, d, tread, radial(a));
            face(a0, b, f, e, rubber, X * (-s));
            face(d, c, g, h, tread, X * s);
            face(b, c, g, f, rubber, t);
            face(a0, d, h, e, rubber, t * (-1));
        }
    turn(O, axis, {{-.078, .143}, {.089, .143}, {.095, .137}, {.095, .131}, {.083, .127}, {-.075, .127}},
         gunmetal, 32, false);
    turn(O, axis, {{.096, .139}, {.096, .134}}, alloy, 32, false);
    turn(O, axis, {{.035, .039}, {.069, .044}, {.077, .034}}, titanium, 12);
    turn(O, axis, {{.077, .019}, {.082, .016}}, gunmetal, 12);
    for (int i = 0; i < 5; i++) {
        double a = i * tau / 5;
        V p = axis * .076 + radial(a) * .027;
        turn(p, axis, {{0, .006}, {.006, .006}}, alloy, 6);
        for (double s : {-1., 1.}) {
            V u = axis * .059 + radial(a + .16 * s) * .035, v = axis * .086 + radial(a + .31 * s + .1) * .134;
            V w = radial(a + .3 * s + pi / 2) * .009;
            beam(u, v, w, axis * .011, titanium, .63);
            face(u - w + axis * .0112, u + w + axis * .0112, v + (w + axis * .0112) * .63,
                 v + (axis * .0112 - w) * .63, alloy, axis);
        }
    }
}
void brake(double side) {
    V axis = X * side;
    turn(O, axis, {{.013, .109}, {.023, .109}}, titanium, 24, false);
    // Split the friction annulus into sectors, each with a through-hole.
    for (int i = 0; i < 12; i++) {
        double a = i * tau / 12;
        V p = axis * .023, center = p + radial(a) * (i % 2 ? .091 : .076);
        auto edge = [&](int j) {
            double angle = a + std::clamp(2 * sin(j * pi / 4), -1., 1.) * pi / 12;
            double r = .075 + .034 * std::clamp(2 * cos(j * pi / 4), -1., 1.);
            return p + radial(angle) * r;
        };
        auto hole = [&](int j) { return center + radial(a + j * pi / 4) * .007; };
        for (int j = 0; j < 8; j++)
            face(edge(j), edge(j + 1), hole(j + 1), hole(j), titanium, axis);
    }
    turn(O, axis, {{-.105, .031}, {.031, .043}}, gunmetal, 12);
    beam({0, -.045, -.091}, {0, .039, -.098}, X * .041, Z * .021, orange, .88);
    box({side * .041, .002, -.096}, {.004, .043, .009}, alloy);
}
constexpr double axle = .565, track = .426, radius = .223;
void arch(double s, double z) {
    // Vary the crown width and roll it under a contrasting carbon lip.
    constexpr Profile profile[] = {{.254, .224}, {.336, .258}, {.45, .269}, {.512, .255},
                                   {.536, .235}, {.539, .221}, {.512, .216}};
    auto normal = [](double a) { return V{0, cos(a), sin(a)}; };
    for (int j = 0; j < 14; j++) {
        double a = (j - 7) * .197, b = a + .197;
        for (int i = 0; i < 6; i++) {
            auto [x, r] = profile[i];
            auto [xx, rr] = profile[i + 1];
            V c{0, radius, z};
            auto p = [&](double w, double h, double angle) { return c + X * (s * w) + normal(angle) * h; };
            auto n = [&](double angle, int k) {
                int left = std::max(0, k - 1), right = std::min(6, k + 1);
                if (k >= 4) {
                    left = i;
                    right = i + 1;
                }
                return normal(angle) * (profile[right].h - profile[left].h) +
                       X * (s * (profile[left].r - profile[right].r));
            };
            patch(p(x, r, a), p(xx, rr, a), p(xx, rr, b), p(x, r, b), i < 4 ? pearl : carbon, n(a, i),
                  n(a, i + 1), n(b, i + 1), n(b, i));
        }
    }
    for (double h : {.16, .285})
        for (double d : {-1., 1.})
            beam({s * .169, h, z + d * .141}, {s * .354, h + .012, z}, Y * .013, Z * .017, titanium, .64);
    V bottom{s * .29, .153, z}, top{s * .243, .416, z}, u = unit(top - bottom);
    tube(bottom, top, .022, alloy);
    V w = cross(Z, u);
    auto coil = [&](int i) {
        double a = tau * i / 7;
        return bottom + (top - bottom) * (.12 + i * .025) + (Z * cos(a) + w * sin(a)) * .036;
    };
    for (int i = 0; i < 28; i++)
        tube(coil(i), coil(i + 1), .0065, orange, 3, false);
}
void rover() {
    mesh.part("body");
    loft(0, {{.088, .177, .777, .093}, {.123, .215, .851, .093}, {.33, .236, .846, .1}}, carbon);
    loft(0,
         {{.3, .24, .819, .09},
          {.367, .306, .862, .123},
          {.405, .318, .756, .145},
          {.433, .29, .568, .18, -.016}},
         pearl, 4);
    // Canopy gasket, roof, optical bridge and rear deck.
    loft(0, {{.418, .312, .545, .115, -.027}, {.436, .306, .532, .118, -.027}}, well);
    loft(0, {{.566, .233, .284, .086, -.064}, {.58, .229, .277, .083, -.065}, {.593, .204, .252, .09, -.07}},
         pearl);
    loft(0, {{.589, .235, .05, .032, .035}, {.606, .224, .041, .026, .035}}, gunmetal, 2);
    turn({0, .601, .035}, Y, {{0, .104}, {.017, .089}}, titanium, 24);
    beam({0, .59, -.231}, {0, .65, -.26}, X * .019, Z * .052, gunmetal, .33);
    // Raked bonnet and inset grille: the outer shoulder ties the lamps to
    // the front wheel openings instead of hanging them off the end caps.
    loft(0,
         {{.274, .421, .071, .059, .848},
          {.343, .431, .093, .088, .834},
          {.398, .34, .139, .105, .695},
          {.431, .276, .105, .09, .596}},
         pearl, 3);
    for (double s : {-1., 1.}) {
        for (double z : {-axle, axle})
            arch(s, z);
        // Haunches taper toward the inset side cooling cassette.
        loft(.302 * s,
             {{.13, .072, .29, .038},
              {.182, .104, .313, .05},
              {.346, .085, .319, .066},
              {.408, .045, .31, .044}},
             pearl, 2);
        loft(.38 * s, {{.105, .049, .32, .026}, {.134, .062, .327, .041}, {.152, .048, .306, .031}}, carbon, 1);
        box({s * .417, .154, 0}, {.012, .01, .535}, signal);
        beam({.392 * s, .213, -.244}, {.373 * s, .334, -.163}, X * .026, Z * .118, gunmetal, 1.27);
        for (int i = 0; i < 5; i++) {
            V p{s * (.417 - i * .004), .22 + i * .023, -.241 + i * .016};
            beam(p - Z * .09, p + Z * (.083 + i * .009), X * .009, Y * .005, titanium);
        }
        beam({s * .41, .194, .288}, {s * .389, .33, .26}, X * .012, Z * .021, gunmetal);
        // A/B/C pillars and crossed cage diagonals under the smoked glazing.
        for (double end : {-1., 1.}) {
            V belt{s * .27, .43, end * .499 - .027}, mid{s * .246, .505, end * .392 - .039},
                roof{s * .209, .572, end * .254 - .064};
            beam(belt, mid, X * .016, Z * .019, pearl);
            beam(mid, roof, X * .016, Z * .019, pearl, .78);
            beam({s * .235, .432, end * .304}, {-s * .185, .558, end * .148}, X * .009, Y * .009, gunmetal);
        }
        beam({s * .309, .432, -.088}, {s * .281, .505, -.103}, X * .007, Z * .016, gunmetal);
        beam({s * .281, .505, -.103}, {s * .233, .572, -.119}, X * .007, Z * .016, gunmetal);
        beam({s * .306, .43, -.422}, {s * .306, .43, .373}, X * .005, Y * .004, alloy);
        beam({s * .394, .339, -.287}, {s * .394, .339, .283}, X * .006, Y * .003, gunmetal);
        beam({s * .19, .438, -.24}, {s * .19, .536, -.119}, X * .051, Z * .022, well, .68);
        // Fenders flow down into the divided end caps.
        loft(.312 * s,
             {{.139, .087, .032, .023, -.843},
              {.288, .132, .055, .043, -.852},
              {.37, .109, .055, .04, -.823},
              {.406, .063, .067, .04, -.776}},
             pearl, 2);
        loft(.332 * s,
             {{.117, .061, .051, .034, .873},
              {.175, .112, .069, .039, .87},
              {.317, .118, .071, .051, .858},
              {.38, .07, .093, .058, .751}},
             pearl, 2);
        beam({s * .202, .433, .569}, {s * .214, .431, .675}, X * .012, Y * .005, carbon, .87);
        beam({s * .214, .431, .675}, {s * .248, .399, .826}, X * .011, Y * .005, carbon, .6);
        // Swept headlamp recess with a matrix behind a continuous DRL brow.
        V edge{s * .104, .286, .948}, sweep{s * .321, .043, -.052};
        beam(edge - Z * .045, edge + sweep - Z * .045, Y * .059, Z * .081, gunmetal, .84);
        beam(edge + Y * .055 - Z * .023, edge + sweep + Y * .048 - Z * .04, Y * .008, Z * .06, pearl, .95);
        beam(edge + Z * .038, edge + sweep + Z * .034, Y * .037, Z * .006, optic, .84);
        for (int i = 0; i < 7; i++) {
            V cell = edge + sweep * (.12 + i * .12) + Z * (.046 - .0005 * i) - Y * .006;
            beam(cell, cell + sweep * .083, Y * .011, Z * .002, led);
        }
        beam(edge + Y * .026 + Z * .045, edge + sweep + Y * .021 + Z * .041, Y * .004, Z * .002, led);
        box({s * .405, .324, .943}, {.009, .041, .006}, amber);
        loft(s * .14,
             {{.378, .055, .07, .027, .708}, {.444, .051, .061, .024, .715}, {.461, .039, .049, .021, .719}},
             gunmetal, 1);
        lens({s * .14, .438, .772}, .024, 12);
        // Recessed tow loops inside the lower intake.
        box({s * .246, .186, .934}, {.135, .067, .031}, well);
        for (double d : {-1., 1.})
            box({s * .246 + d * .027, .182, .958}, {.011, .014, .044}, orange);
        box({s * .246, .182, .978}, {.062, .014, .012}, orange);
        for (int i = 0; i < 5; i++)
            beam({s * .075, .229 - i * .019, -.918}, {s * .352, .229 - i * .019, -.918}, Y * .004, Z * .012,
                 titanium);
        beam({s * .243, .391, -.604}, {s * .228, .357, -.879}, X * .036, Y * .016, gunmetal);
        beam({s * .037, .435, -.579}, {s * .037, .404, -.758}, X * .009, Y * .004, carbon);
        for (int i = 0; i < 4; i++)
            beam({s * .05, .435 - i * .008, -.594 - i * .045}, {s * .201, .435 - i * .008, -.594 - i * .045},
                 Z * .012, Y * .006, carbon);
    }
    loft(0, {{.082, .397, .086, .039, .878}, {.103, .467, .103, .061, .867}, {.121, .442, .091, .068, .871}},
         carbon, 2);
    beam({0, .084, .79}, {0, .147, .926}, X * .208, Y * .013, titanium, .81);
    box({0, .207, .902}, {.42, .164, .094}, well);
    for (int i = -5; i <= 5; i++)
        box({i * .03, .204, .951}, {.007, .121, .012}, gunmetal);
    box({0, .302, .961}, {.223, .083, .038}, gunmetal);
    box({0, .31, .981}, {.092, .012, .007}, signal);
    box({0, .239, -.871}, {.752, .214, .082}, carbon);
    loft(0, {{.345, .394, .054, .05, -.863}, {.376, .389, .064, .058, -.855}, {.39, .36, .051, .044, -.839}},
         gunmetal, 2);
    box({0, .303, -.916}, {.806, .068, .022}, optic);
    box({0, .31, -.929}, {.777, .023, .009}, tail);
    box({0, .284, -.929}, {.598, .006, .009}, tail);
    for (int i = -4; i <= 4; i++)
        beam({i * .073, .114, -.686}, {i * .088, .099, -.965}, X * .009, Y * .022, carbon, 1.59);
    mesh.part("canopy");
    loft(0, {{.435, .306, .532, .118, -.027}, {.505, .277, .422, .112, -.039}, {.569, .231, .282, .084, -.064}},
         window, 6, false);
    mesh.part("lidar", {0, .616, .035});
    turn(O, Y, {{0, .088}, {.012, .096}, {.066, .092}, {.079, .077}}, gunmetal, 24);
    turn(O, Y, {{.015, .097}, {.06, .097}}, optic, 24, false);
    turn(O, Y, {{.019, .098}, {.028, .098}}, signal, 24, false);
    for (int i = 0; i < 8; i++) {
        V n{cos(i * pi / 4), 0, sin(i * pi / 4)};
        beam(n * .097 + Y * .037, n * .097 + Y * .053, n * .002, cross(n, Y) * .006, led);
    }
    for (double z : {axle, -axle})
        for (double s : {1., -1.}) {
            std::string id = std::string(z > 0 ? "F" : "R") + (s > 0 ? "L" : "R");
            V pivot{s * track, radius, z};
            mesh.part("wheel" + id, pivot);
            wheel(s);
            mesh.part("hub" + id, pivot);
            brake(s);
        }
}
constexpr double motorX = .424, motorZ = .34, rotorY = .134, blade = .264;
void motor(V p) {
    turn(p, Y, {{-.091, .028}, {-.067, .051}, {-.021, .064}, {.024, .064}}, carbon);
    turn(p, Y, {{-.061, .053}, {-.047, .058}}, signal, 20, false);
    turn(p, Y, {{.024, .071}, {.036, .075}, {.044, .071}}, titanium, 20, false);
    turn(p, Y, {{.044, .063}, {.064, .063}}, copper, 24, false);
    turn(p, Y, {{.064, .071}, {.078, .073}, {.095, .072}, {.111, .05}, {.116, .028}}, gunmetal, 24);
    turn(p, Y, {{.078, .0735}, {.083, .0735}}, alloy, 24, false);
    for (int i = 0; i < 12; i++) {
        double a = i * tau / 12;
        V v{cos(a), 0, sin(a)}, w = cross(v, Y);
        beam(p + v * .065 + Y * .041, p + v * .065 + Y * .066 + w * .007, v * .003, w * .006, titanium);
        V l = p + v * .068 + Y * .1, h = p + v * .049 + Y * .113 + w * .008;
        face(l - w * .008, l + w * .008, h + w * .005, h - w * .005, well, Y);
    }
}
void propeller(double twist) {
    turn(O, Y, {{-.019, .024}, {.006, .028}, {.017, .018}, {.021, .009}}, titanium, 16);
    turn(O, Y, {{.021, .011}, {.026, .009}}, gunmetal, 6);
    for (double s : {-1., 1.}) {
        // Spanwise sweep, chord taper, camber and washout.
        auto foil = [&](int i, int j) {
            double u = i / 12., v = j / 4., chord = .013 + .019 * sin(pi * u) - .006 * u;
            double sweep = .02 * sin(pi * u) - .017 * u;
            return V{s * (.018 + .245 * u), .003 * sin(v * pi) + twist * (v - .5) * chord * (.64 - .39 * u),
                     s * (sweep + (2 * v - 1) * chord)};
        };
        for (int i = 0; i < 12; i++)
            for (int j = 0; j < 4; j++) {
                V a = foil(i, j), b = foil(i + 1, j), c = foil(i + 1, j + 1), d = foil(i, j + 1);
                Material m = i == 10 ? amber : i == 11 ? pearl : carbon;
                face(a, b, c, d, m, Y);
                face(a, b, c, d, m, Y * (-1));
            }
    }
}
void drone() {
    mesh.part("body");
    loft(0,
         {{-.107, .087, .228, .074},
          {-.083, .124, .286, .095},
          {-.03, .153, .31, .097},
          {.022, .157, .319, .102}},
         carbon, 5);
    loft(0, {{.021, .158, .321, .102}, {.038, .161, .323, .1}, {.047, .156, .318, .101}}, gunmetal, 5);
    loft(0,
         {{.046, .156, .318, .101},
          {.071, .153, .312, .104},
          {.104, .126, .266, .094},
          {.114, .104, .244, .084}},
         pearl, 5);
    // Split battery spine, inset charge meter and rear latch.
    loft(0, {{.11, .096, .19, .034, -.053}, {.124, .101, .194, .037, -.053}, {.148, .085, .177, .035, -.053}},
         carbon);
    loft(0, {{.148, .081, .173, .032, -.053}, {.153, .074, .167, .028, -.053}}, gunmetal, 2);
    box({0, .154, -.061}, {.043, .005, .184}, well);
    for (int i = 0; i < 6; i++)
        box({0, .157, -.133 + i * .029}, {.026, .003, .018}, i < 5 ? signal : titanium);
    box({0, .087, -.308}, {.156, .044, .039}, gunmetal);
    box({0, .087, -.33}, {.129, .012, .009}, signal);
    loft(0, {{-.021, .095, .034, .02, .294}, {.052, .102, .039, .018, .294}, {.07, .093, .032, .021, .291}},
         gunmetal, 3);
    box({0, .022, .332}, {.178, .061, .008}, well);
    for (double s : {-1., 1.}) {
        lens({s * .059, .024, .334}, .027, 20);
        tube({s * .059, .024, .346}, {s * .059, .024, .347}, .008, Material{{.011, .055, .16}, .12, .47}, 16);
        tube({s * .059 - .004, .028, .347}, {s * .059 - .004, .028, .348}, .002, led, 8);
        box({s * .107, .065, .297}, {.047, .012, .02}, signal);
        box({s * .155, .004, 0}, {.012, .059, .249}, well);
        for (int i = -4; i <= 4; i++)
            beam({s * .162, -.021, .024 * i - .011}, {s * .164, .027, .024 * i + .009}, X * .006, Z * .004,
                 titanium);
        beam({s * .111, .114, .18}, {s * .111, .114, -.179}, X * .006, Y * .005, gunmetal);
        for (double j : {-1., 1.}) {
            V p{s * motorX, 0, j * motorZ}, root{s * .102, .007, j * .162}, arm = p - root;
            V w = unit(cross(arm, Y));
            beam(root, p, w * .057, Y * .036, carbon, .61);
            for (double edge : {-1., 1.})
                beam(root + w * (.041 * edge) + Y * .035, p + w * (.024 * edge) + Y * .021, w * .006, Y * .006,
                     gunmetal, .68);
            for (double k : {.186, .275}) {
                V mid = root + arm * k;
                beam(mid - arm * .033, mid + arm * .033, w * .057, Y * .041, titanium, .98);
                for (double edge : {-1., 1.}) {
                    V stud = mid + w * (edge * .04) + Y * .042;
                    tube(stud, stud + Y * .004, .007, well, 6);
                }
            }
            motor(p);
            // Splayed outriggers and shock-isolated runners.
            V foot{s * .179, -.249, j * .201}, joint{s * .091, -.058, j * .12};
            beam(joint, foot, X * .016, Z * .036, carbon, .48);
            tube(joint, joint + (foot - joint) * .18, .026, titanium, 12);
            tube(foot, foot + Z * (j * .047) + Y * .019, .013, gunmetal);
            tube(foot - Z * .023, foot + Z * .023, .018, rubber, 12);
            tube(foot, foot + (joint - foot) * .095, .018, titanium);
            tube(foot, {s * .099, -.084, j * .013}, .006, gunmetal);
        }
        tube({s * .179, -.249, -.201}, {s * .179, -.249, .201}, .012, carbon, 12);
    }
    for (double j : {-1., 1.})
        tube({-.114, -.104, j * .136}, {.114, -.104, j * .136}, .009, titanium);
    for (double s : {-1., 1.}) {
        for (int i = 0; i < 3; i++)
            box({s * .047, .111, .152 + i * .019}, {.061, .011, .008}, carbon);
        for (double j : {-1., 1.})
            tube({s * .06, .152, j * .14 - .053}, {s * .06, .155, j * .14 - .053}, .006, titanium, 6);
    }
    // Yaw race, roll shaft, U-yoke and trunnions around the pitch barrel.
    V a{0, -.076, .194}, c{0, -.175, .222};
    turn(a, Y, {{-.052, .046}, {-.04, .057}, {-.024, .057}, {-.01, .071}}, titanium, 24);
    turn(a, Y, {{-.039, .058}, {-.031, .058}}, copper, 24, false);
    turn(c, Z, {{-.126, .03}, {-.116, .043}, {-.082, .043}, {-.062, .03}}, gunmetal, 24);
    beam({0, -.105, .163}, c - Z * .105, X * .024, Z * .018, titanium);
    box(c - Z * .075, {.178, .023, .024}, titanium);
    for (double s : {-1., 1.}) {
        beam(c + X * (.081 * s) - Z * .08, c + X * (.081 * s), X * .011, Y * .018, titanium);
        turn(c, X * s, {{.054, .029}, {.093, .032}, {.102, .024}}, gunmetal, 16);
        tube(c + X * (.101 * s), c + X * (.105 * s), .018, alloy, 16);
    }
    turn(c, Z, {{-.066, .041}, {-.049, .064}, {.024, .065}, {.041, .058}}, carbon, 32);
    turn(c, Z, {{.036, .061}, {.05, .06}, {.056, .056}}, titanium, 32);
    turn(c, Z, {{.056, .056}, {.061, .055}}, copper, 32, false);
    turn(c, Z, {{.061, .055}, {.085, .055}, {.089, .052}, {.089, .043}, {.069, .043}}, gunmetal, 32, false);
    turn(c, Z, {{.064, .044}, {.076, .041}, {.08, .029}, {.082, .013}}, optic, 32);
    turn(c, Z, {{.082, .027}, {.082, .026}}, Material{{.067, .22, .43}, .14, .75}, 32, false);
    turn(c, Z, {{.082, .023}, {.084, .018}, {.086, .011}}, optic, 24);
    turn(c + V{-.009, .011, .085}, Z, {{0, .003}, {.001, .002}}, Material{{.24, .51, 1}, .1, 0, 1.1}, 12);
    turn(c, Z, {{.087, .046}, {.087, .044}}, alloy, 32, false);
    int index = 0;
    for (double j : {-1., 1.})
        for (double s : {-1., 1.}) {
            V pivot{s * motorX, rotorY, j * motorZ};
            std::string id = std::to_string(index++);
            mesh.part("rotor" + id, pivot);
            propeller(s * j);
            mesh.part("blur" + id, pivot);
            turn(O, Y, {{0, blade}, {0, .034}}, blur, 64, false);
        }
}
} // namespace

int main() {
    std::ofstream meta;
    meta.exceptions(std::ios::failbit | std::ios::badbit);
    meta.open("dashboard/assets/models_meta.json");
    meta << R"({
  "version": 1, "endian": "little", "stride": 16,
  "attributes": [
    {"name":"position","offset":0,"format":"snorm16x3"},
    {"name":"normal","offset":6,"format":"snorm8x3"},
    {"name":"linearRGB","offset":9,"format":"unorm8x3"},
    {"name":"surface","offset":12,"format":"uint8x4","decode":"roughness / 255, metallic / 255, emission / 32, shaderType - 32"}
  ],
  "indices": "uint16, absolute vertex indices, CCW triangles",
  "offsets": "absolute bytes; vertices are local to part pivot in model units, +Y up +Z forward",
)";
    rover();
    mesh.write("rover", meta, SHIELD_ROBOT_RADIUS / mesh.roverRadius());
    meta << ",\n";
    mesh = Mesh{};
    drone();
    // The swept propeller tip, not the safety visualization, bounds the sphere.
    mesh.write("drone", meta, SHIELD_ROBOT_RADIUS / mesh.sweptRadius());
    meta << "\n}\n";
    meta.close();
}
