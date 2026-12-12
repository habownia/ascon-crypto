/**
 * @file pio_runner.cpp
 * @brief Punkt wejscia testow Unity dla PlatformIO na ESP8266.
 */

#if defined(ARDUINO) && defined(PIO_UNIT_TESTING)
#include <Arduino.h>

extern "C" {
int run_all_ascon_tests(void);
}

void setup() {
    delay(2000);
    run_all_ascon_tests();
}

void loop() {
    delay(1000);
}
#endif
