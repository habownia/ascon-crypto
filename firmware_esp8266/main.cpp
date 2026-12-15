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
static uint8_t g_demo_msg2[LINE_MAX_LEN + 1];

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

static int print_kat_check(const char *label, const uint8_t *got, const uint8_t *expected, size_t len)
{
    int ok = memcmp(got, expected, len) == 0;
    Serial.printf("  %-20s %s\n", label, ok ? "[ OK ] zgodny z NIST" : "[BLAD] niezgodny z NIST");
    return ok;
}

static void print_aead_status(int ret)
{
    if (ret == ASCON_SUCCESS) {
        Serial.println(F("  Wynik:               ASCON_SUCCESS - tag poprawny"));
    } else {
        Serial.println(F("  Wynik:               ASCON_TAG_MISMATCH - wiadomosc odrzucona"));
    }
}

static void cmd_demo(const char *text)
{
    while (text != NULL && *text == ' ') {
        ++text;
    }
    const char *msg = (text != NULL && *text != '\0') ? text : "Ascon dziala na ESP8266!";
    size_t len = strlen(msg);
    size_t ad_len = strlen(DEMO_AD);

    if (len == 0 || len > LINE_MAX_LEN) {
        Serial.println(F("Uzycie: demo [tekst] (1..256 B)"));
        return;
    }

    static const uint8_t KAT_AEAD_TAG[ASCON_AEAD128_TAG_LEN] = {
        0x4f, 0x9c, 0x27, 0x82, 0x11, 0xbe, 0xc9, 0x31,
        0x6b, 0xf6, 0x8f, 0x46, 0xee, 0x8b, 0x2e, 0xc6
    };
    static const uint8_t KAT_HASH[ASCON_HASH256_DIGEST_LEN] = {
        0x0b, 0x3b, 0xe5, 0x85, 0x0f, 0x2f, 0x6b, 0x98,
        0xca, 0xf2, 0x9f, 0x8f, 0xde, 0xa8, 0x9b, 0x64,
        0xa1, 0xfa, 0x70, 0xaa, 0x24, 0x9b, 0x8f, 0x83,
        0x9b, 0xd5, 0x3b, 0xaa, 0x30, 0x4d, 0x92, 0xb2
    };
    static const uint8_t KAT_XOF[32] = {
        0x47, 0x3d, 0x5e, 0x61, 0x64, 0xf5, 0x8b, 0x39,
        0xdf, 0xd8, 0x4a, 0xac, 0xdb, 0x8a, 0xe4, 0x2e,
        0xc2, 0xd9, 0x1f, 0xed, 0x33, 0x38, 0x8e, 0xe0,
        0xd9, 0x60, 0xd9, 0xb3, 0x99, 0x32, 0x95, 0xc6
    };

    uint8_t tag[ASCON_AEAD128_TAG_LEN];
    uint8_t kat_out[ASCON_HASH256_DIGEST_LEN];
    uint8_t empty_pt[1] = {0};
    uint8_t empty_ct[1];
    int kat_ok = 1;

    Serial.println(F("[0] Zgodnosc z oficjalnymi wektorami NIST (KAT, puste wejscie)"));
    ascon_aead128_encrypt(empty_ct, tag, empty_pt, 0, NULL, 0, DEMO_NONCE, DEMO_KEY);
    kat_ok &= print_kat_check("AEAD128 tag:", tag, KAT_AEAD_TAG, sizeof(tag));
    ascon_hash256(kat_out, NULL, 0);
    kat_ok &= print_kat_check("Hash256:", kat_out, KAT_HASH, sizeof(kat_out));
    ascon_xof128(kat_out, 32, NULL, 0);
    kat_ok &= print_kat_check("XOF128 (32 B):", kat_out, KAT_XOF, 32);

    yield();

    Serial.println(F("\n[1] Ascon-AEAD128: szyfrowanie"));
    Serial.printf("  Wiadomosc:           \"%s\"\n", msg);
    Serial.printf("  Dane skojarzone AD:  \"%s\"\n", DEMO_AD);
    ascon_aead128_encrypt(g_ct, tag, (const uint8_t *)msg, len,
                          (const uint8_t *)DEMO_AD, ad_len, DEMO_NONCE, DEMO_KEY);
    Serial.print(F("  Szyfrogram:          "));
    print_hex(g_ct, len);
    Serial.print(F("  Tag (16 B):          "));
    print_hex(tag, sizeof(tag));

    Serial.println(F("\n[2] Ascon-AEAD128: odszyfrowanie"));
    int ret = ascon_aead128_decrypt(g_pt, g_ct, len, tag,
                                    (const uint8_t *)DEMO_AD, ad_len, DEMO_NONCE, DEMO_KEY);
    print_aead_status(ret);
    if (ret == ASCON_SUCCESS) {
        Serial.printf("  Odzyskana wiadomosc: \"%.*s\"\n", (int)len, (const char *)g_pt);
    }

    Serial.println(F("\n[3] Atak: zmiana 1 bitu szyfrogramu"));
    g_ct[0] ^= 0x01;
    ret = ascon_aead128_decrypt(g_pt, g_ct, len, tag,
                              (const uint8_t *)DEMO_AD, ad_len, DEMO_NONCE, DEMO_KEY);
    print_aead_status(ret);
    g_ct[0] ^= 0x01;

    Serial.println(F("\n[4] Atak: zmiana 1 bitu tagu"));
    tag[0] ^= 0x01;
    ret = ascon_aead128_decrypt(g_pt, g_ct, len, tag,
                              (const uint8_t *)DEMO_AD, ad_len, DEMO_NONCE, DEMO_KEY);
    print_aead_status(ret);
    tag[0] ^= 0x01;

    Serial.println(F("\n[5] Atak: podmiana danych skojarzonych (AD)"));
    ret = ascon_aead128_decrypt(g_pt, g_ct, len, tag,
                              (const uint8_t *)"esp8266-evil", 12, DEMO_NONCE, DEMO_KEY);
    print_aead_status(ret);

    yield();

    Serial.println(F("\n[6] Ascon-Hash256 i efekt lawinowy"));
    uint8_t h1[ASCON_HASH256_DIGEST_LEN];
    uint8_t h2[ASCON_HASH256_DIGEST_LEN];
    memcpy(g_demo_msg2, msg, len);
    g_demo_msg2[len] = '.';
    ascon_hash256(h1, (const uint8_t *)msg, len);
    ascon_hash256(h2, g_demo_msg2, len + 1);
    Serial.print(F("  Hash(wiadomosc):     "));
    print_hex(h1, sizeof(h1));
    Serial.print(F("  Hash(wiadomosc+\".\"): "));
    print_hex(h2, sizeof(h2));

    int diff_bits = 0;
    for (size_t i = 0; i < sizeof(h1); ++i) {
        for (uint8_t x = (uint8_t)(h1[i] ^ h2[i]); x != 0; x >>= 1) {
            diff_bits += (x & 1u);
        }
    }
    Serial.printf("  -> rozni sie %d z 256 bitow\n", diff_bits);

    Serial.println(F("\n[7] Ascon-XOF128: spojnosc prefiksu"));
    uint8_t x16[16];
    ascon_xof128(x16, sizeof(x16), (const uint8_t *)msg, len);
    ascon_xof128(g_xof_out, 64, (const uint8_t *)msg, len);
    Serial.print(F("  XOF(16 B):           "));
    print_hex(x16, sizeof(x16));
    Serial.print(F("  XOF(64 B):           "));
    print_hex(g_xof_out, 64);
    Serial.printf("  -> 16 B jest poczatkiem 64 B: %s\n",
                  (memcmp(x16, g_xof_out, sizeof(x16)) == 0) ? "TAK" : "NIE");
    Serial.println(kat_ok ? F("\nWszystkie wektory KAT zgodne ze standardem.")
                          : F("\nUWAGA: niezgodnosc z wektorami KAT!"));
}

static void print_help(void)
{
    Serial.println(F("Polecenia:"));
    Serial.println(F("  demo [tekst]               - pelny pokaz (NIST KAT, AEAD + 3 ataki, lawina Hash256, XOF128)"));
    Serial.println(F("  hash <tekst>               - Ascon-Hash256 z tekstu"));
    Serial.println(F("  xof <n> <tekst>            - Ascon-XOF128, n bajtow wyjscia (1..256)"));
    Serial.println(F("  aead <tekst>               - Ascon-AEAD128 (szyfrowanie, deszyfrowanie, atak)"));
    Serial.println(F("  aead-trunc <4..16> <tekst> - Ascon-AEAD128 ze skroconym tagiem"));
    Serial.println(F("  aead-nm <tekst>            - Ascon-AEAD128 z maskowaniem nonce (32 B klucz)"));
}

static void handle_command(const char *line)
{
    if (strcmp(line, "demo") == 0) {
        cmd_demo(NULL);
    } else if (strncmp(line, "demo ", 5) == 0) {
        cmd_demo(line + 5);
    } else if (strncmp(line, "hash ", 5) == 0) {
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
    Serial.println(F(" Etap 3: Demo NIST KAT / Hash256 / XOF128 / AEAD128"));
    Serial.println(F("============================================================"));

    cmd_demo("Ascon dziala na ESP8266!");
    Serial.println();

    print_help();
    Serial.print(F("> "));
}

void loop()
{
    poll_serial();
}

#endif /* PIO_UNIT_TESTING */
