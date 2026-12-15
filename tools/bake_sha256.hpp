#pragma once
#include <bit>
#include <cstddef>
#include <cstdint>
#include <iomanip>
#include <span>
#include <sstream>
#include <string>
#include <vector>

namespace bake {
using std::uint32_t;
using std::uint64_t;
// SHA-256 on exactly the byte sequence written to the asset.
inline std::string sha256(std::span<const std::byte> bytes) {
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

} // namespace bake
