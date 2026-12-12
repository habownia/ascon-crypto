#ifndef PIO_UNIT_TESTING

#include <Arduino.h>
#include <stdlib.h>
#include <string.h>

#include "ascon/ascon.h"

static const uint32_t SERIAL_BAUD = 115200;
static const size_t LINE_MAX_LEN = 256;
static const size_t XOF_MAX_OUT = 256;

static char g_line[LINE_MAX_LEN + 1];
static size_t g_line_len = 0;
static uint8_t g_xof_out[XOF_MAX_OUT];

static void print_hex(const uint8_t *buf, size_t len)
{
    static const char HEX_DIGITS[] = "0123456789abcdef";
    for (size_t i = 0; i < len; ++i) {
        Serial.write(HEX_DIGITS[buf[i] >> 4]);
        Serial.write(HEX_DIGITS[buf[i] & 0x0f]);
    }
    Serial.println();
}

static void cmd_hash(const char *text)
{
    uint8_t digest[ASCON_HASH256_DIGEST_LEN];
    size_t len = strlen(text);

    if (ascon_hash256(digest, (const uint8_t *)text, len) != 0) {
        Serial.println(F("Blad ascon_hash256"));
        return;
    }
    Serial.printf("Wiadomosc (%u B): \"%s\"\n", (unsigned)len, text);
    Serial.print(F("Hash256: "));
    print_hex(digest, sizeof(digest));
}

static void cmd_xof(const char *args)
{
    char *end = NULL;
    long n = strtol(args, &end, 10);
    if (end == args || n < 1 || n > (long)XOF_MAX_OUT) {
        Serial.println(F("Uzycie: xof <n> <tekst>, n = 1..256"));
        return;
    }
    while (*end == ' ') {
        ++end;
    }
    size_t len = strlen(end);

    if (ascon_xof128(g_xof_out, (size_t)n, (const uint8_t *)end, len) != 0) {
        Serial.println(F("Blad ascon_xof128"));
        return;
    }
    Serial.printf("Wiadomosc (%u B): \"%s\"\n", (unsigned)len, end);
    Serial.printf("XOF128 (%ld B): ", n);
    print_hex(g_xof_out, (size_t)n);
}

static void print_help(void)
{
    Serial.println(F("Polecenia:"));
    Serial.println(F("  hash <tekst>      - Ascon-Hash256 z tekstu"));
    Serial.println(F("  xof <n> <tekst>   - Ascon-XOF128, n bajtow wyjscia (1..256)"));
}

static void handle_command(const char *line)
{
    if (strncmp(line, "hash ", 5) == 0) {
        cmd_hash(line + 5);
    } else if (strncmp(line, "xof ", 4) == 0) {
        cmd_xof(line + 4);
    } else {
        print_help();
    }
    Serial.print(F("> "));
}

static void poll_serial(void)
{
    while (Serial.available() > 0) {
        char c = (char)Serial.read();
        if (c == '\r' || c == '\n') {
            if (g_line_len > 0) {
                g_line[g_line_len] = '\0';
                Serial.println();
                handle_command(g_line);
                g_line_len = 0;
            }
        } else if (c == '\b' || c == 0x7f) {
            if (g_line_len > 0) {
                g_line_len--;
            }
        } else if (g_line_len < LINE_MAX_LEN && c >= ' ') {
            g_line[g_line_len++] = c;
        }
    }
}

void setup()
{
    Serial.begin(SERIAL_BAUD);
    delay(1500);

    Serial.println();
    Serial.println(F("============================================================"));
    Serial.printf(" Ascon (NIST SP 800-232) na mikrokontrolerze, wersja %d.%d.%d\n",
                  ASCON_VERSION_MAJOR, ASCON_VERSION_MINOR, ASCON_VERSION_PATCH);
    Serial.println(F(" Etap 3: Hash256 / XOF128 - J. Duliban"));
    Serial.println(F("============================================================"));

    cmd_hash("Ascon na ESP8266");
    cmd_xof("32 Ascon na ESP8266");
    Serial.println();

    print_help();
    Serial.print(F("> "));
}

void loop()
{
    poll_serial();
}

#endif /* PIO_UNIT_TESTING */
