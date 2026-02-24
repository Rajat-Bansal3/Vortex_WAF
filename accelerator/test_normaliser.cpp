#include <cstdint>
#include <cstdlib>
#include <iostream>
#include <cstring>

static int hex_value(char c)
{
    if ('0' <= c && '9' >= c)
        return c - '0';
    if ('a' <= c && 'f' >= c)
        return c - 'a' + 10;
    if ('A' <= c && 'F' >= c)
        return c - 'A' + 10;
    return -1;
}

static int parse_decimal(const uint8_t *data, size_t start, size_t end)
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

static int parse_hex(const uint8_t *data, size_t start, size_t end)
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

static void ltrim(char *s)
{
    size_t start = 0;
    while (s[start] && std::isspace(static_cast<unsigned char>(s[start])))
    {
        start++;
    }
    if (start > 0)
    {
        size_t len = std::strlen(s);
        std::memmove(s, s + start, len - start + 1);
    }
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
                int val = 0;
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
                    if (val >= 0 && val <= 255)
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
    if (start > 0)
    {
        memmove(data, data + start, w - start);
    }
    return w;
}
int main()
{
    {
        uint8_t buf[] = "HELLO WORLD";
        size_t len = normalise_data(buf, sizeof(buf) - 1);
        buf[len] = '\0';
        std::cout << buf << "  // expected: hello world\n";
    }

    {
        uint8_t buf[] = "Hello%20World%21";
        size_t len = normalise_data(buf, sizeof(buf) - 1);
        buf[len] = '\0';
        std::cout << buf << "  // expected: hello world!\n";
    }

    {
        uint8_t buf[] = "A&#65;B";
        size_t len = normalise_data(buf, sizeof(buf) - 1);
        buf[len] = '\0';
        std::cout << buf << "  // expected: aab\n";
    }

    {
        uint8_t buf[] = "&#x41;&#x42;&#x43;";
        size_t len = normalise_data(buf, sizeof(buf) - 1);
        buf[len] = '\0';
        std::cout << buf << "  // expected: abc\n";
    }

    {
        uint8_t buf[] = "   hello   world   ";
        size_t len = normalise_data(buf, sizeof(buf) - 1);
        buf[len] = '\0';
        std::cout << buf << "  // expected: hello world\n";
    }

    {
        uint8_t buf[] = "HELLO\t\nWORLD";
        size_t len = normalise_data(buf, sizeof(buf) - 1);
        buf[len] = '\0';
        std::cout << buf << "  // expected: hello world\n";
    }

    {
        uint8_t buf[] = "%3Cscript%3E";
        size_t len = normalise_data(buf, sizeof(buf) - 1);
        buf[len] = '\0';
        std::cout << buf << "  // expected: <script>\n";
    }

    {
        uint8_t buf[] = "mixed%20&#x41;Text";
        size_t len = normalise_data(buf, sizeof(buf) - 1);
        buf[len] = '\0';
        std::cout << buf << "  // expected: mixed atext\n";
    }

    {
        uint8_t buf[] = "no_changes_needed";
        size_t len = normalise_data(buf, sizeof(buf) - 1);
        buf[len] = '\0';
        std::cout << buf << "  // expected: no_changes_needed\n";
    }

    {
        uint8_t buf[] = "invalid%ZZ%3G&#999999;";
        size_t len = normalise_data(buf, sizeof(buf) - 1);
        buf[len] = '\0';
        std::cout << buf << "  // expected: invalid%zz%3g&#999999;\n";
    }

    {
        uint8_t buf[300] = {};
        buf[0] = '&';
        buf[1] = '#';
        buf[2] = 'x';
        buf[3] = '3';
        buf[4] = 'c';
        buf[5] = ';';
        buf[6] = 'a';
        size_t len = normalise_data(buf, 300);
        buf[len] = '\0';
        std::cout << buf << "  // expected: <a\n";
    }

    {
        uint8_t buf[] = "%48&#x45;%4C%4C&#79;";
        size_t len = normalise_data(buf, sizeof(buf) - 1);
        buf[len] = '\0';
        std::cout << buf << "  // expected: hello\n";
    }

    {
        uint8_t buf[] = "\t  \n  Mixed  \t Spaces \n\n ";
        size_t len = normalise_data(buf, sizeof(buf) - 1);
        buf[len] = '\0';
        std::cout << buf << "  // expected: mixed spaces\n";
    }

    {
        uint8_t buf[] = "bad%G1%ZZ&#999999;Text";
        size_t len = normalise_data(buf, sizeof(buf) - 1);
        buf[len] = '\0';
        std::cout << buf << "  // expected: bad%g1%zz&#999999;text\n";
    }

    {
        uint8_t buf[] = "emoji: &#128512;";
        size_t len = normalise_data(buf, sizeof(buf) - 1);
        buf[len] = '\0';
        std::cout << buf << "  // expected: emoji: &#128512;\n";
    }

    {
        uint8_t buf[] = "already_normalized";
        size_t len = normalise_data(buf, sizeof(buf) - 1);
        buf[len] = '\0';
        std::cout << buf << "  // expected: already_normalized\n";
    }

    {
        uint8_t buf[] = "%48%45%4C%4C%4F";
        size_t len = normalise_data(buf, sizeof(buf) - 1);
        buf[len] = '\0';
        std::cout << buf << "  // expected: hello\n";
    }

    {
        uint8_t buf[] = "   \t\n   ";
        size_t len = normalise_data(buf, sizeof(buf) - 1);
        buf[len] = '\0';
        std::cout << "\"" << buf << "\"" << "  // expected: \"\"\n";
    }
    {
        uint8_t buf[] = "<script>/*evil*/alert(1);</script>";
        size_t len = normalise_data(buf, sizeof(buf) - 1);
        buf[len] = '\0';
        std::cout << "\"" << buf << "\"" << "  // expected: <script> alert(1);</script>\n";
    }

    return 0;
}