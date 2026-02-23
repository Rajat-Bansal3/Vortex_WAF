#include <immintrin.h>
#include <cstdint>

extern "C"
{

    constexpr uint8_t WAF_TRIGGERS[] = {
        '<', '>', '/', '\\', '.', '=', '(', ')',
        '\'', '"', ';',
        '{', '}', '[', ']', '$', '_', ':', '%',
        '*', '@', '|', '&', '!'};

    static const uint8_t *waf_table()
    {
        static uint8_t table[256];
        static const bool initialized = []
        {
            for (auto c : WAF_TRIGGERS)
            {
                table[c] = 1;
            }
            return true;
        }();
        (void)initialized;

        return table;
    }

    int32_t c_fast_scan(const uint8_t *data, size_t len)
    {
        const uint8_t *table = waf_table();

        size_t j = 0;

        for (; j + 32 <= len; j += 32)
        {
            __m256i chunk = _mm256_loadu_si256(reinterpret_cast<const __m256i *>(data + j));
            alignas(32) uint8_t bytes[32];
            _mm256_store_si256(reinterpret_cast<__m256i *>(bytes), chunk);
            uint32_t hit = 0;
            for (int k = 0; k < 32; ++k)
                hit |= table[bytes[k]];

            if (hit)
                return 1;
        }
        for (; j < len; ++j)
            if (table[data[j]])
                return 1;
        return 0;
    }
}