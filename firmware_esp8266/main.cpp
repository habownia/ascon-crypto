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
static uint8_t g_ct[LINE_MAX_LEN];
static uint8_t g_pt[LINE_MAX_LEN];

/* Przykladowe stale demo (w produkcji klucz i nonce musza pochodzic z bezpiecznego CSPRNG). */
static const uint8_t DEMO_KEY[ASCON_AEAD128_KEY_LEN] = {
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
    0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f
};
static const uint8_t DEMO_KEY_NM[ASCON_AEAD128_NM_KEY_LEN] = {
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
    0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
    0xa0, 0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7,
    0xa8, 0xa9, 0xaa, 0xab, 0xac, 0xad, 0xae, 0xaf
};
static const uint8_t DEMO_NONCE[ASCON_AEAD128_NONCE_LEN] = {
    0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
    0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f
};
static const char DEMO_AD[] = "esp8266-uart";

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
    Serial.printf("Wiadomosc (%lu B): \"%s\"\n", (unsigned long)len, text);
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
    Serial.printf("Wiadomosc (%lu B): \"%s\"\n", (unsigned long)len, end);
    Serial.printf("XOF128 (%ld B): ", n);
    print_hex(g_xof_out, (size_t)n);
}

static void cmd_aead(const char *text)
{
    size_t len = strlen(text);
    size_t ad_len = strlen(DEMO_AD);
    uint8_t tag[ASCON_AEAD128_TAG_LEN];

    if (len == 0 || len > LINE_MAX_LEN) {
        Serial.println(F("Uzycie: aead <tekst> (1..256 B)"));
        return;
    }

    if (ascon_aead128_encrypt(g_ct, tag, (const uint8_t *)text, len,
                              (const uint8_t *)DEMO_AD, ad_len,
                              DEMO_NONCE, DEMO_KEY) != ASCON_SUCCESS) {
        Serial.println(F("Blad ascon_aead128_encrypt"));
        return;
    }

    Serial.printf("Wiadomosc (%lu B): \"%s\" (AD: \"%s\")\n",
                  (unsigned long)len, text, DEMO_AD);
    Serial.print(F("Szyfrogram: "));
    print_hex(g_ct, len);
    Serial.print(F("Tag (16 B): "));
    print_hex(tag, sizeof(tag));

    int dec_ret = ascon_aead128_decrypt(g_pt, g_ct, len, tag,
                                        (const uint8_t *)DEMO_AD, ad_len,
                                        DEMO_NONCE, DEMO_KEY);
    if (dec_ret == ASCON_SUCCESS) {
        Serial.printf("Deszyfrowanie: ASCON_SUCCESS -> \"%.*s\"\n", (int)len, (const char *)g_pt);
    } else {
        Serial.println(F("Deszyfrowanie: BLAD weryfikacji tagu"));
    }

    /* Symulacja ataku: przeklamanie 1 bitu szyfrogramu */
    g_ct[0] ^= 0x01;
    int tamper_ret = ascon_aead128_decrypt(g_pt, g_ct, len, tag,
                                           (const uint8_t *)DEMO_AD, ad_len,
                                           DEMO_NONCE, DEMO_KEY);
    Serial.printf("Atak (1 bit):  %s\n",
                  (tamper_ret == ASCON_TAG_MISMATCH) ? "ASCON_TAG_MISMATCH - odrzucono" : "BLAD!");
}

static void cmd_aead_trunc(const char *args)
{
    char *end = NULL;
    long tag_len = strtol(args, &end, 10);
    if (end == args || tag_len < (long)ASCON_AEAD128_MIN_TAG_LEN ||
        tag_len > (long)ASCON_AEAD128_TAG_LEN) {
        Serial.println(F("Uzycie: aead-trunc <tag_len 4..16> <tekst>"));
        return;
    }
    while (*end == ' ') {
        ++end;
    }
    size_t len = strlen(end);
    if (len == 0 || len > LINE_MAX_LEN) {
        Serial.println(F("Uzycie: aead-trunc <tag_len 4..16> <tekst>"));
        return;
    }

    uint8_t tag[ASCON_AEAD128_TAG_LEN];
    size_t ad_len = strlen(DEMO_AD);

    if (ascon_aead128_encrypt_truncated(g_ct, tag, (size_t)tag_len,
                                        (const uint8_t *)end, len,
                                        (const uint8_t *)DEMO_AD, ad_len,
                                        DEMO_NONCE, DEMO_KEY) != ASCON_SUCCESS) {
        Serial.println(F("Blad ascon_aead128_encrypt_truncated"));
        return;
    }

    Serial.printf("AEAD128-Trunc (%ld B tag, %lu B tekst): \"%s\"\n",
                  tag_len, (unsigned long)len, end);
    Serial.print(F("Szyfrogram: "));
    print_hex(g_ct, len);
    Serial.printf("Tag (%ld B):  ", tag_len);
    print_hex(tag, (size_t)tag_len);

    int dec_ret = ascon_aead128_decrypt_truncated(g_pt, g_ct, len, tag, (size_t)tag_len,
                                                  (const uint8_t *)DEMO_AD, ad_len,
                                                  DEMO_NONCE, DEMO_KEY);
    Serial.printf("Deszyfrowanie: %s -> \"%.*s\"\n",
                  (dec_ret == ASCON_SUCCESS) ? "ASCON_SUCCESS" : "BLAD",
                  (int)len, (const char *)g_pt);
}

static void cmd_aead_nm(const char *text)
{
    size_t len = strlen(text);
    size_t ad_len = strlen(DEMO_AD);
    uint8_t tag[ASCON_AEAD128_TAG_LEN];

    if (len == 0 || len > LINE_MAX_LEN) {
        Serial.println(F("Uzycie: aead-nm <tekst> (1..256 B)"));
        return;
    }

    if (ascon_aead128_nm_encrypt(g_ct, tag, (const uint8_t *)text, len,
                                 (const uint8_t *)DEMO_AD, ad_len,
                                 DEMO_NONCE, DEMO_KEY_NM) != ASCON_SUCCESS) {
        Serial.println(F("Blad ascon_aead128_nm_encrypt"));
        return;
    }

    Serial.printf("AEAD128-NonceMasking (32 B klucz, %lu B tekst): \"%s\"\n",
                  (unsigned long)len, text);
    Serial.print(F("Szyfrogram: "));
    print_hex(g_ct, len);
    Serial.print(F("Tag (16 B): "));
    print_hex(tag, sizeof(tag));

    int dec_ret = ascon_aead128_nm_decrypt(g_pt, g_ct, len, tag,
                                           (const uint8_t *)DEMO_AD, ad_len,
                                           DEMO_NONCE, DEMO_KEY_NM);
    Serial.printf("Deszyfrowanie: %s -> \"%.*s\"\n",
                  (dec_ret == ASCON_SUCCESS) ? "ASCON_SUCCESS" : "BLAD",
                  (int)len, (const char *)g_pt);
}

static void print_help(void)
{
    Serial.println(F("Polecenia:"));
    Serial.println(F("  hash <tekst>               - Ascon-Hash256 z tekstu"));
    Serial.println(F("  xof <n> <tekst>            - Ascon-XOF128, n bajtow wyjscia (1..256)"));
    Serial.println(F("  aead <tekst>               - Ascon-AEAD128 (szyfrowanie, deszyfrowanie, atak)"));
    Serial.println(F("  aead-trunc <4..16> <tekst> - Ascon-AEAD128 ze skroconym tagiem"));
    Serial.println(F("  aead-nm <tekst>            - Ascon-AEAD128 z maskowaniem nonce (32 B klucz)"));
}

static void handle_command(const char *line)
{
    if (strncmp(line, "hash ", 5) == 0) {
        cmd_hash(line + 5);
    } else if (strncmp(line, "xof ", 4) == 0) {
        cmd_xof(line + 4);
    } else if (strncmp(line, "aead ", 5) == 0) {
        cmd_aead(line + 5);
    } else if (strncmp(line, "aead-trunc ", 11) == 0) {
        cmd_aead_trunc(line + 11);
    } else if (strncmp(line, "aead-nm ", 8) == 0) {
        cmd_aead_nm(line + 8);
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
    Serial.println(F(" Etap 3: Hash256 / XOF128 / AEAD128 + Warianty"));
    Serial.println(F("============================================================"));

    cmd_hash("Ascon na ESP8266");
    cmd_xof("32 Ascon na ESP8266");
    Serial.println();
    cmd_aead("Ascon AEAD128 na ESP8266!");
    Serial.println();

    print_help();
    Serial.print(F("> "));
}

void loop()
{
    poll_serial();
}

#endif /* PIO_UNIT_TESTING */
