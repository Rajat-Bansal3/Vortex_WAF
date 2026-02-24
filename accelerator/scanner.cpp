#include <immintrin.h>
#include <cstdint>
#include <cstring>
#include <iostream>
extern "C"
{
    int hex_value(char c)
    {
        if (c >= '0' && c <= '9')
            return c - '0';
        if (c >= 'a' && c <= 'f')
            return c - 'a' + 10;
        if (c >= 'A' && c <= 'F')
            return c - 'A' + 10;
        return -1;
    }

    size_t parse_decimal(const uint8_t *data, size_t start, size_t end)
    {
        int val = 0;
        for (size_t i = start; i < end; i++)
        {
            if (data[i] < '0' || data[i] > '9')
                break;
            val = val * 10 + (data[i] - '0');
        }
        return val;
    }

    size_t parse_hex(const uint8_t *data, size_t start, size_t end)
    {
        int val = 0;
        for (size_t i = start; i < end; i++)
        {
            int h = hex_value(data[i]);
            if (h < 0)
                break;
            val = val * 16 + h;
        }
        return val;
    }

    size_t normalise_data(uint8_t *data, size_t len)
    {
        if (!data || len == 0)
            return 0;
        size_t w = 0;
        bool last_was_space = false;
        for (size_t r = 0; r < len; ++r)
        {
            uint8_t c = data[r];

            if (c == '%' && r + 2 < len)
            {
                int hi = hex_value(data[r + 1]);
                int lo = hex_value(data[r + 2]);
                if (hi >= 0 && lo >= 0)
                {
                    c = (hi << 4) | lo;
                    r += 2;
                }
            }
            if (r + 1 < len && data[r] == '/' && data[r + 1] == '*')
            {
                r += 2;
                while (r + 1 < len && !(data[r] == '*' && data[r + 1] == '/'))
                {
                    r++;
                }
                if (r + 1 < len)
                    r += 1;

                if (!last_was_space)
                {
                    data[w++] = 0x20;
                    last_was_space = true;
                }
                continue;
            }
            if (c == '&')
            {
                size_t tmp = r + 1;
                if (tmp < len && data[tmp] == '#')
                {
                    tmp++;
                    size_t val = 0;
                    bool hex = false;
                    if (tmp < len && (data[tmp] == 'x' || data[tmp] == 'X'))
                    {
                        hex = true;
                        tmp++;
                    }
                    size_t num_start = tmp;
                    while (tmp < len && data[tmp] != ';')
                        tmp++;
                    if (tmp < len)
                    {
                        if (hex)
                        {
                            val = parse_hex(data, num_start, tmp);
                        }
                        else
                        {
                            val = parse_decimal(data, num_start, tmp);
                        }
                        if (val <= 255)
                        {
                            c = (uint8_t)val;
                            r = tmp;
                        }
                    }
                }
            }
            if (c >= 'A' && c <= 'Z')
            {
                c += 32;
            }
            if (c == 0x09 || c == 0x0A || c == 0x0D || c == 0x20)
            {
                if (!last_was_space)
                {
                    data[w++] = 0x20;
                    last_was_space = true;
                }
            }
            else
            {
                data[w++] = c;
                last_was_space = false;
            }
        }
        if (w > 0 && data[w - 1] == 0x20)
        {
            w--;
        }
        size_t start = 0;
        while (start < w && data[start] == 0x20)
        {
            start++;
        }
        w -= start;
        if (start > 0)
        {
            memmove(data, data + start, w);
        }
        return w;
    }

    int32_t c_fast_scan(uint8_t *data, size_t len)
    {
        len = normalise_data(data, len);
        __m256i v_lt = _mm256_set1_epi8('<');
        __m256i v_gt = _mm256_set1_epi8('>');
        __m256i v_sq = _mm256_set1_epi8('\'');
        __m256i v_dq = _mm256_set1_epi8('"');
        __m256i v_sc = _mm256_set1_epi8(';');
        __m256i v_bt = _mm256_set1_epi8('`');
        __m256i v_tilde = _mm256_set1_epi8('~');
        __m256i v_lparen = _mm256_set1_epi8('(');
        __m256i v_rparen = _mm256_set1_epi8(')');
        __m256i v_bs = _mm256_set1_epi8('\\');
        __m256i v_slash = _mm256_set1_epi8('/');
        __m256i v_eq = _mm256_set1_epi8('=');
        __m256i v_dash = _mm256_set1_epi8('-');
        __m256i v_hash = _mm256_set1_epi8('#');
        __m256i v_star = _mm256_set1_epi8('*');
        __m256i v_dol = _mm256_set1_epi8('$');
        size_t j = 0;

        for (; j + 32 <= len; j += 32)
        {
            __m256i chunk = _mm256_loadu_si256(reinterpret_cast<const __m256i *>(data + j));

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
            uint8_t c = data[j];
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
}