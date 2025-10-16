#include <iostream>
#include <fstream>
#include <sstream>
#include <iomanip>
#include <vector>
#include <cstdint>

const uint32_t constants_table[] = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
};

static inline uint32_t rotr32(uint32_t v, unsigned s) {
    return (v >> s) | (v << (32 - s));
}

void process_block(uint32_t state[8], const uint8_t message_block[64]) {
    uint32_t word_schedule[64];
    for (int i = 0; i < 16; ++i) {
        word_schedule[i] = (static_cast<uint32_t>(message_block[i * 4 + 0]) << 24) |
                           (static_cast<uint32_t>(message_block[i * 4 + 1]) << 16) |
                           (static_cast<uint32_t>(message_block[i * 4 + 2]) << 8)  |
                           (static_cast<uint32_t>(message_block[i * 4 + 3]) << 0);
    }
    for (int i = 16; i < 64; ++i) {
        uint32_t s0 = rotr32(word_schedule[i - 15], 7) ^ rotr32(word_schedule[i - 15], 18) ^ (word_schedule[i - 15] >> 3);
        uint32_t s1 = rotr32(word_schedule[i - 2], 17) ^ rotr32(word_schedule[i - 2], 19) ^ (word_schedule[i - 2] >> 10);
        word_schedule[i] = word_schedule[i - 16] + s0 + word_schedule[i - 7] + s1;
    }

    uint32_t hash_a = state[0];
    uint32_t hash_b = state[1];
    uint32_t hash_c = state[2];
    uint32_t hash_d = state[3];
    uint32_t hash_e = state[4];
    uint32_t hash_f = state[5];
    uint32_t hash_g = state[6];
    uint32_t hash_h = state[7];

    for (int i = 0; i < 64; ++i) {
        uint32_t S1 = rotr32(hash_e, 6) ^ rotr32(hash_e, 11) ^ rotr32(hash_e, 25);
        uint32_t ch = (hash_e & hash_f) ^ ((~hash_e) & hash_g);
        uint32_t temp1 = hash_h + S1 + ch + constants_table[i] + word_schedule[i];
        uint32_t S0 = rotr32(hash_a, 2) ^ rotr32(hash_a, 13) ^ rotr32(hash_a, 22);
        uint32_t maj = (hash_a & hash_b) ^ (hash_a & hash_c) ^ (hash_b & hash_c);
        uint32_t temp2 = S0 + maj;

        hash_h = hash_g;
        hash_g = hash_f;
        hash_f = hash_e;
        hash_e = hash_d + temp1;
        hash_d = hash_c;
        hash_c = hash_b;
        hash_b = hash_a;
        hash_a = temp1 + temp2;
    }

    state[0] += hash_a;
    state[1] += hash_b;
    state[2] += hash_c;
    state[3] += hash_d;
    state[4] += hash_e;
    state[5] += hash_f;
    state[6] += hash_g;
    state[7] += hash_h;
}

std::string get_file(const std::string& path) {
    std::ifstream f(path, std::ios::binary);
    std::stringstream ss;
    ss << f.rdbuf();
    return ss.str();
}

std::string to_hex(const std::vector<uint8_t>& data) {
    std::ostringstream out;
    for (size_t i = 0; i < data.size(); ++i) {
        out << std::hex << std::setw(2) << std::setfill('0') << static_cast<int>(data[i]);
    }
    return out.str();
}

void sha256_bytes(const std::string& text, std::vector<uint8_t>& final_digest) {
    uint32_t state[8] = {
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
        0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19
    };

    uint64_t bit_len = static_cast<uint64_t>(text.size()) * 8ull;

    std::vector<uint8_t> padded_message;
    padded_message.reserve(((text.size() + 9 + 63) / 64) * 64);
    for (size_t i = 0; i < text.size(); ++i) padded_message.push_back(static_cast<uint8_t>(text[i]));
    padded_message.push_back(0x80);

    size_t mod_len = padded_message.size() % 64;
    size_t pad_zeros = (mod_len <= 56) ? (56 - mod_len) : (56 + (64 - mod_len));
    for (size_t i = 0; i < pad_zeros; ++i) padded_message.push_back(0x00);

    for (int i = 7; i >= 0; --i) padded_message.push_back(static_cast<uint8_t>((bit_len >> (i * 8)) & 0xff));

    for (size_t i = 0; i < padded_message.size(); i += 64) {
        const uint8_t* message_block = &padded_message[i];
        process_block(state, message_block);
    }

    final_digest.clear();
    for (int i = 0; i < 8; ++i) {
        final_digest.push_back(static_cast<uint8_t>((state[i] >> 24) & 0xff));
        final_digest.push_back(static_cast<uint8_t>((state[i] >> 16) & 0xff));
        final_digest.push_back(static_cast<uint8_t>((state[i] >> 8) & 0xff));
        final_digest.push_back(static_cast<uint8_t>((state[i] >> 0) & 0xff));
    }
}

int main() {
    std::string name = "lakshmialgo256.txt";
    std::string data = get_file(name);

    if (data.size() == 0) {
        std::cerr << "File read failed or it has no content." << std::endl;
        return 1;
    }

    std::vector<uint8_t> final_digest;
    sha256_bytes(data, final_digest);

    std::cout << "Hash (SHA-256): " << to_hex(final_digest) << std::endl;
    return 0;
}
