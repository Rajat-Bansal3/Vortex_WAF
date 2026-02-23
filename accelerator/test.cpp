#include <immintrin.h>
#include <cstdint>
#include <iostream>
#include <cstdlib>
#include <cstring>

uint8_t *normalise_data(const uint8_t *data)
{
}

int32_t
c_fast_scan_multi(const uint8_t *data, size_t len)
{
    const uint8_t *payload = normalise_data(data);
    __m256i v_lt = _mm256_set1_epi8('<');
    __m256i v_gt = _mm256_set1_epi8('>');
    __m256i v_sq = _mm256_set1_epi8('\''); // single quote
    __m256i v_dq = _mm256_set1_epi8('"');  // double quote
    __m256i v_sc = _mm256_set1_epi8(';');
    __m256i v_bt = _mm256_set1_epi8('`'); // backtick
    __m256i v_tilde = _mm256_set1_epi8('~');
    __m256i v_lparen = _mm256_set1_epi8('(');
    __m256i v_rparen = _mm256_set1_epi8(')');
    __m256i v_bs = _mm256_set1_epi8('\\'); // backslash
    __m256i v_slash = _mm256_set1_epi8('/');
    __m256i v_eq = _mm256_set1_epi8('=');
    __m256i v_dash = _mm256_set1_epi8('-');
    __m256i v_hash = _mm256_set1_epi8('#');
    __m256i v_star = _mm256_set1_epi8('*');
    __m256i v_dol = _mm256_set1_epi8('$');
    size_t j = 0;

    for (; j + 32 <= len; j += 32)
    {
        __m256i chunk = _mm256_loadu_si256(reinterpret_cast<const __m256i *>(payload + j));
        alignas(32) uint8_t bytes[32];
        _mm256_store_si256(reinterpret_cast<__m256i *>(bytes), chunk);

        __m256i cmp = _mm256_cmpeq_epi8(chunk, v_lt);
        cmp = _mm256_or_si256(cmp, _mm256_cmpeq_epi8(chunk, v_gt));
        cmp = _mm256_or_si256(cmp, _mm256_cmpeq_epi8(chunk, v_sq));
        cmp = _mm256_or_si256(cmp, _mm256_cmpeq_epi8(chunk, v_dq));
        cmp = _mm256_or_si256(cmp, _mm256_cmpeq_epi8(chunk, v_sc));
        cmp = _mm256_or_si256(cmp, _mm256_cmpeq_epi8(chunk, v_bt));
        cmp = _mm256_or_si256(cmp, _mm256_cmpeq_epi8(chunk, v_tilde));
        cmp = _mm256_or_si256(cmp, _mm256_cmpeq_epi8(chunk, v_lparen));
        cmp = _mm256_or_si256(cmp, _mm256_cmpeq_epi8(chunk, v_rparen));
        cmp = _mm256_or_si256(cmp, _mm256_cmpeq_epi8(chunk, v_bs));
        cmp = _mm256_or_si256(cmp, _mm256_cmpeq_epi8(chunk, v_slash));
        cmp = _mm256_or_si256(cmp, _mm256_cmpeq_epi8(chunk, v_eq));
        cmp = _mm256_or_si256(cmp, _mm256_cmpeq_epi8(chunk, v_dash));
        cmp = _mm256_or_si256(cmp, _mm256_cmpeq_epi8(chunk, v_hash));
        cmp = _mm256_or_si256(cmp, _mm256_cmpeq_epi8(chunk, v_star));
        cmp = _mm256_or_si256(cmp, _mm256_cmpeq_epi8(chunk, v_dol));

        if (_mm256_movemask_epi8(cmp) != 0)
        {
            return 1;
        }
    }
    for (; j < len; ++j)
    {
        uint8_t c = payload[j];
        if (
            c == '<' || c == '>' ||
            c == '\'' || c == '"' ||
            c == ';' || c == '`' ||
            c == '~' ||
            c == '(' || c == ')' ||
            c == '\\' || c == '/' ||
            c == '=' ||
            c == '-' ||
            c == '#' ||
            c == '*' ||
            c == '$')
        {
            return 1;
        }
    }
    return 0;
}

int main()
{
    {
        const uint8_t buf[] = "helloWorld123";
        std::cout << c_fast_scan_multi(buf, sizeof(buf) - 1) << "\n"; // expected: 0
    }

    {
        uint8_t buf[64];
        std::memset(buf, 'A', sizeof(buf));
        std::cout << c_fast_scan_multi(buf, sizeof(buf)) << "\n"; // expected: 0
    }

    {
        const uint8_t buf[] = "short";
        std::cout << c_fast_scan_multi(buf, sizeof(buf) - 1) << "\n"; // expected: 0
    }
    {
        const uint8_t buf[] = {0xff, 0xfe, 0xfd};
        std::cout << c_fast_scan_multi(buf, sizeof(buf)) << "\n"; // expected: 0
    }

    {
        const uint8_t buf[] = "<";
        std::cout << c_fast_scan_multi(buf, sizeof(buf) - 1) << "\n"; // expected: 1
    }

    {
        const uint8_t buf[] = "ab<cd";
        std::cout << c_fast_scan_multi(buf, sizeof(buf) - 1) << "\n"; // expected: 1
    }

    {
        uint8_t buf[64] = {};
        buf[0] = '<';
        std::cout << c_fast_scan_multi(buf, sizeof(buf)) << "\n"; // expected: 1
    }

    {
        uint8_t buf[64] = {};
        buf[31] = '<';
        std::cout << c_fast_scan_multi(buf, sizeof(buf)) << "\n"; // expected: 1
    }

    {
        uint8_t buf[64] = {};
        buf[32] = '<';
        std::cout << c_fast_scan_multi(buf, sizeof(buf)) << "\n"; // expected: 1
    }

    {
        uint8_t buf[64] = {};
        buf[63] = '<';
        std::cout << c_fast_scan_multi(buf, sizeof(buf)) << "\n"; // expected: 1
    }

    {
        const uint8_t buf[] = "sh<rt";
        std::cout << c_fast_scan_multi(buf, sizeof(buf) - 1) << "\n"; // expected: 1
    }

    {
        const uint8_t buf[] = {0xff, '<', 0xfe};
        std::cout << c_fast_scan_multi(buf, sizeof(buf)) << "\n"; // expected: 1
    }

    {
        const uint8_t buf[] = "$select";
        std::cout << c_fast_scan_multi(buf, sizeof(buf) - 1) << "selc\n"; // expected: 1
    }
    {
        const uint8_t buf[] = "UNI/**/ON SEL--ECT";
        std::cout << c_fast_scan_multi(buf, sizeof(buf) - 1) << "\n"; // expected: 1
    }
    {
        const uint8_t buf[] = "&#x3cscript";
        std::cout << c_fast_scan_multi(buf, sizeof(buf) - 1) << "\n"; // expected: 1
    }
    {
        const uint8_t buf[] = {
            0x01, 0x9f, 0xff, 'A', 'B',
            '/', '*', 'x', 's', 's',
            '*', '/', 0x00, 0x7f};
        std::cout << c_fast_scan_multi(buf, sizeof(buf)) << "\n"; // expected: 1
    }
    {
        const uint8_t buf[] = "%3Cscript%3E";
        std::cout << c_fast_scan_multi(buf, sizeof(buf) - 1) << "\n"; // expected: 1
    }

    return 0;
}