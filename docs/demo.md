# Polecenia Demo — Ascon (NIST SP 800-232)

## 1. PC (`Makefile`)

```bash
make                  # Zbudowanie biblioteki build/libascon.a
make clean            # Wyczyszczenie build/

make test             # Wszystkie testy (30)

make demo             # Demo na PC (domyslny tekst)
make demo MSG="tekst" # Demo na PC z wlasnym tekstem
```

---

## 2. ESP8266 (`PlatformIO`)

```bash
pio run                    # Kompilacja firmware (lub: make pio-build)
pio run -t upload          # Wgranie na plytke (lub: make pio-upload)
pio device monitor         # Monitor UART 115200 baud (lub: make pio-monitor)
pio run -t upload -t monitor # Wgranie + otwarcie monitora
pio test                   # Uruchomienie 30 testow Unity na plytce (lub: make pio-test)
```