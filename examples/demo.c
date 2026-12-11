/**
 * @file demo.c
 * @brief Przyklad dzialania Ascon-AEAD128 i Ascon-Hash256.
 *
 * Uruchomienie: make demo  lub  make demo MSG="tekst"
 */

#include "ascon/ascon.h"

#include <stdio.h>
#include <string.h>

#define MAX_LEN 1024

static void print_hex(const char *label, const uint8_t *buf, size_t len)
{
    printf("  %-22s", label);
    for (size_t i = 0; i < len; ++i) {
        printf("%02x", buf[i]);
    }
    printf("\n");
}

static void print_result(int ret)
{
    if (ret == ASCON_SUCCESS) {
        printf("  %-22s%s\n", "Wynik:", "ASCON_SUCCESS - tag poprawny");
    } else {
        printf("  %-22s%s\n", "Wynik:", "ASCON_TAG_MISMATCH - wiadomosc odrzucona");
    }
}

static int print_kat(const char *label, const uint8_t *got, const uint8_t *expected, size_t len)
{
    int ok = memcmp(got, expected, len) == 0;
    printf("  %-22s%s\n", label, ok ? "[ OK ] zgodny z NIST" : "[BLAD] niezgodny z NIST");
    return ok;
}

int main(int argc, char *argv[])
{
    const char *msg = (argc > 1) ? argv[1] : "Ascon dziala na naszej implementacji!";
    const char *ad = "naglowek: id=7";
    size_t msg_len = strlen(msg);
    size_t ad_len = strlen(ad);

    uint8_t key[16], nonce[16], tag[16];
    uint8_t ct[MAX_LEN], pt[MAX_LEN];
    int ret;

    if (msg_len == 0 || msg_len > MAX_LEN) {
        printf("Wiadomosc musi miec od 1 do %d bajtow.\n", MAX_LEN);
        return 1;
    }

    /* stale wartosci tylko do pokazu - normalnie klucz losowy, a nonce sie nie powtarza */
    for (int i = 0; i < 16; ++i) {
        key[i] = (uint8_t)i;
        nonce[i] = (uint8_t)(0x10 + i);
    }

        static const uint8_t kat_aead_tag[16] = {
        0x4f,0x9c,0x27,0x82,0x11,0xbe,0xc9,0x31,0x6b,0xf6,0x8f,0x46,0xee,0x8b,0x2e,0xc6 };
    static const uint8_t kat_hash[32] = {
        0x0b,0x3b,0xe5,0x85,0x0f,0x2f,0x6b,0x98,0xca,0xf2,0x9f,0x8f,0xde,0xa8,0x9b,0x64,
        0xa1,0xfa,0x70,0xaa,0x24,0x9b,0x8f,0x83,0x9b,0xd5,0x3b,0xaa,0x30,0x4d,0x92,0xb2 };
    static const uint8_t kat_xof[32] = {
        0x47,0x3d,0x5e,0x61,0x64,0xf5,0x8b,0x39,0xdf,0xd8,0x4a,0xac,0xdb,0x8a,0xe4,0x2e,
        0xc2,0xd9,0x1f,0xed,0x33,0x38,0x8e,0xe0,0xd9,0x60,0xd9,0xb3,0x99,0x32,0x95,0xc6 };
    uint8_t empty_pt[1] = {0}, empty_ct[1], kat_out[32];
    int kat_ok = 1;

    printf("[0] Zgodnosc z oficjalnymi wektorami NIST (KAT, puste wejscie)\n");
    ascon_aead128_encrypt(empty_ct, tag, empty_pt, 0, NULL, 0, nonce, key);
    kat_ok &= print_kat("AEAD128 tag:", tag, kat_aead_tag, 16);
    ascon_hash256(kat_out, NULL, 0);
    kat_ok &= print_kat("Hash256:", kat_out, kat_hash, 32);
    ascon_xof128(kat_out, 32, NULL, 0);
    kat_ok &= print_kat("XOF128 (32 B):", kat_out, kat_xof, 32);
    printf("\n");

    printf("[1] Ascon-AEAD128: szyfrowanie\n");
    printf("  %-22s\"%s\"\n", "Wiadomosc:", msg);
    printf("  %-22s\"%s\"\n", "Dane skojarzone (AD):", ad);
    ascon_aead128_encrypt(ct, tag, (const uint8_t *)msg, msg_len, (const uint8_t *)ad, ad_len, nonce, key);
    print_hex("Szyfrogram:", ct, msg_len);
    print_hex("Tag:", tag, 16);

    printf("\n[2] Ascon-AEAD128: odszyfrowanie\n");
    ret = ascon_aead128_decrypt(pt, ct, msg_len, tag, (const uint8_t *)ad, ad_len, nonce, key);
    print_result(ret);
    if (ret == ASCON_SUCCESS) {
        printf("  %-22s\"%.*s\"\n", "Odzyskana wiadomosc:", (int)msg_len, (char *)pt);
    }

    printf("\n[3] Atak: zmiana 1 bitu szyfrogramu\n");
    ct[0] ^= 0x01;
    ret = ascon_aead128_decrypt(pt, ct, msg_len, tag, (const uint8_t *)ad, ad_len, nonce, key);
    print_result(ret);
    ct[0] ^= 0x01;

    printf("\n[4] Atak: podmiana danych skojarzonych\n");
    ret = ascon_aead128_decrypt(pt, ct, msg_len, tag, (const uint8_t *)"naglowek: id=8", 14, nonce, key);
    print_result(ret);

    printf("\n[5] Ascon-Hash256\n");
    uint8_t h1[32], h2[32], msg2[MAX_LEN + 1];
    memcpy(msg2, msg, msg_len);
    msg2[msg_len] = '.';
    ascon_hash256(h1, (const uint8_t *)msg, msg_len);
    ascon_hash256(h2, msg2, msg_len + 1);
    print_hex("Hash(wiadomosc):", h1, 32);
    print_hex("Hash(wiadomosc+\".\"):", h2, 32);

    int diff = 0;
    for (int i = 0; i < 32; ++i) {
        for (uint8_t x = h1[i] ^ h2[i]; x; x >>= 1) {
            diff += x & 1;
        }
    }
    printf("  -> rozni sie %d z 256 bitow\n", diff);

    printf("\n[6] Ascon-XOF128: wynik o wybranej dlugosci\n");
    {
        uint8_t x16[16], x64[64];
        ascon_xof128(x16, sizeof(x16), (const uint8_t *)msg, msg_len);
        ascon_xof128(x64, sizeof(x64), (const uint8_t *)msg, msg_len);
        print_hex("XOF(wiadomosc, 16 B):", x16, sizeof(x16));
        print_hex("XOF(wiadomosc, 64 B):", x64, sizeof(x64));
        printf("  -> krotszy wynik to poczatek dluzszego: %s\n",
               memcmp(x16, x64, sizeof(x16)) == 0 ? "TAK" : "NIE");
    }

    printf("\n%s\n", kat_ok ? "Wszystkie wektory KAT zgodne ze standardem."
                            : "UWAGA: niezgodnosc z wektorami KAT!");
    return kat_ok ? 0 : 1;
}
