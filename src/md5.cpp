#include "md5.hpp"
#include <fstream>
#include <sstream>
#include <iomanip>
#include <cstring>
#include <stdint.h>

class MD5 {
public:
    MD5();
    void update(const unsigned char* input, size_t length);
    void finalize();
    std::string hexdigest() const;
    
private:
    void transform(const uint8_t block[64]);
    
    bool finalized;
    uint8_t buffer[64];
    uint32_t count[2];
    uint32_t state[4];
    uint8_t digest[16];
};

// Константы MD5
static const uint32_t S[64] = {
    7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22,
    5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20,
    4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23,
    6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21
};

static const uint32_t K[64] = {
    0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee,
    0xf57c0faf, 0x4787c62a, 0xa8304613, 0xfd469501,
    0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be,
    0x6b901122, 0xfd987193, 0xa679438e, 0x49b40821,
    0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa,
    0xd62f105d, 0x02441453, 0xd8a1e681, 0xe7d3fbc8,
    0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed,
    0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a,
    0xfffa3942, 0x8771f681, 0x6d9d6122, 0xfde5380c,
    0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70,
    0x289b7ec6, 0xeaa127fa, 0xd4ef3085, 0x04881d05,
    0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665,
    0xf4292244, 0x432aff97, 0xab9423a7, 0xfc93a039,
    0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
    0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1,
    0xf7537e82, 0xbd3af235, 0x2ad7d2bb, 0xeb86d391
};

MD5::MD5() : finalized(false) {
    count[0] = count[1] = 0;
    state[0] = 0x67452301;
    state[1] = 0xefcdab89;
    state[2] = 0x98badcfe;
    state[3] = 0x10325476;
}

void MD5::update(const unsigned char* input, size_t length) {
    size_t index = count[0] / 8 % 64;
    
    if ((count[0] += (length << 3)) < (length << 3)) count[1]++;
    count[1] += (length >> 29);
    
    size_t firstpart = 64 - index;
    size_t i;
    
    if (length >= firstpart) {
        memcpy(&buffer[index], input, firstpart);
        transform(buffer);
        
        for (i = firstpart; i + 63 < length; i += 64)
            transform(&input[i]);
        
        index = 0;
    } else {
        i = 0;
    }
    
    memcpy(&buffer[index], &input[i], length - i);
}

void MD5::finalize() {
    static unsigned char padding[64] = {0x80};
    
    if (!finalized) {
        unsigned char bits[8];
        uint32_t old_count[2];
        memcpy(old_count, count, 8);
        
        size_t index = count[0] / 8 % 64;
        size_t padLen = (index < 56) ? (56 - index) : (120 - index);
        update(padding, padLen);
        
        for (int i = 0; i < 8; i++)
            bits[i] = (old_count[i/4] >> ((i%4)*8)) & 0xff;
        update(bits, 8);
        
        for (int i = 0; i < 4; i++)
            for (int j = 0; j < 4; j++)
                digest[i*4+j] = (state[i] >> (j*8)) & 0xff;
        
        finalized = true;
    }
}

std::string MD5::hexdigest() const {
    if (!finalized) return "";
    
    char buf[33];
    for (int i = 0; i < 16; i++)
        sprintf(buf + i*2, "%02x", digest[i]);
    buf[32] = 0;
    
    return std::string(buf);
}

void MD5::transform(const uint8_t block[64]) {
    uint32_t a = state[0], b = state[1], c = state[2], d = state[3];
    uint32_t x[16];
    
    for (int i = 0, j = 0; j < 64; i++, j += 4)
        x[i] = block[j] | (block[j+1] << 8) | (block[j+2] << 16) | (block[j+3] << 24);
    
    for (int i = 0; i < 64; i++) {
        uint32_t f, g;
        
        if (i < 16) {
            f = (b & c) | ((~b) & d);
            g = i;
        } else if (i < 32) {
            f = (d & b) | ((~d) & c);
            g = (5*i + 1) % 16;
        } else if (i < 48) {
            f = b ^ c ^ d;
            g = (3*i + 5) % 16;
        } else {
            f = c ^ (b | (~d));
            g = (7*i) % 16;
        }
        
        f = f + a + K[i] + x[g];
        a = d;
        d = c;
        c = b;
        b = b + ((f << S[i]) | (f >> (32 - S[i])));
    }
    
    state[0] += a;
    state[1] += b;
    state[2] += c;
    state[3] += d;
}

std::string md5_from_file(const std::string& filename) {
    std::ifstream file(filename, std::ios::binary);
    if (!file) return "";
    
    MD5 md5;
    char buffer[8192];
    
    while (file.read(buffer, sizeof(buffer)) || file.gcount() > 0) {
        md5.update((unsigned char*)buffer, file.gcount());
    }
    
    md5.finalize();
    return md5.hexdigest();
}

std::string md5_from_string(const std::string& content) {
    MD5 md5;
    md5.update((unsigned char*)content.c_str(), content.length());
    md5.finalize();
    return md5.hexdigest();
}