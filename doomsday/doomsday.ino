// ===== LabServer Challenge-Response Token Generator (ASK + LPF) =====
// DATA:   D9 (Timer1 toggle, 15 Hz carrier gated)
// JAMMER: D6 (tone(), 5500 Hz)
// RX:     A1 (biased with 10k/10k divider)

#include <ctype.h>
#include <stdint.h>
#include <string.h>
#include <Crypto.h>
#include <SHA256.h>

const int DATA_PIN = 9;     // OC1A
const int JAM_PIN  = 6;
const int RX_PIN   = A1;

const uint16_t DATA_HZ = 15;
const uint16_t JAM_HZ  = 5500;

// Each bit is measured as: OFF window then ON window
const uint16_t WIN_MS    = 80;
const uint16_t SETTLE_MS = 15;

// Threshold margin for 0-bit stability (5% of baseline OFF energy)
// Increase divisor for less margin, decrease for more margin.
const long BIT_MARGIN_DIVISOR = 20;

// Server protocol constants (match challenge.h / auth.h)
const size_t CHALLENGE_LEN  = 6;
const size_t USER_TOKEN_LEN = 8;
const char   USER_PIN[]     = "948271630519";

// ----- Timer1 on D9 -----
void timer1_setup() {
  pinMode(DATA_PIN, OUTPUT);
  TCCR1A = 0;
  TCCR1B = 0;
  TCCR1B |= (1 << WGM12);                 // CTC
  TCCR1B |= (1 << CS12) | (1 << CS10);    // prescaler=1024
  TCCR1A &= ~(1 << COM1A0);
  digitalWrite(DATA_PIN, LOW);
}

void data_set_freq(uint16_t f) {
  uint16_t ocr = (uint16_t)((F_CPU / (2UL * 1024UL * (unsigned long)f)) - 1UL);
  OCR1A = ocr;
}

void data_on()  { TCCR1A |=  (1 << COM1A0); }
void data_off() { TCCR1A &= ~(1 << COM1A0); digitalWrite(DATA_PIN, LOW); }

long measureEnergyWindow(uint16_t windowMs) {
  unsigned long t0 = millis();
  long acc = 0;
  while (millis() - t0 < windowMs) {
    int v = analogRead(RX_PIN);
    acc += abs(v - 512);
  }
  return acc;
}

// Measure energy with DATA forced OFF, then DATA forced ON (if bitWanted=1).
// Carrier ON lowers measured energy; margin prevents 0 -> 1 noise flips.
bool sendAndReadBit_Differential(bool bitWanted) {
  // Phase A: force OFF and measure baseline energy
  data_off();
  delay(SETTLE_MS);
  long eOff = measureEnergyWindow(WIN_MS - SETTLE_MS);

  // Phase B: depending on bitWanted, either turn ON or keep OFF
  if (bitWanted) {
    data_set_freq(DATA_HZ);
    data_on();
  } else {
    data_off();
  }

  delay(SETTLE_MS);
  long eNow = measureEnergyWindow(WIN_MS - SETTLE_MS);
  data_off();

  long margin = eOff / BIT_MARGIN_DIVISOR;
  return (eNow + margin < eOff);
}

uint8_t sendAndReadByte(uint8_t b) {
  uint8_t r = 0;

  // Start bit (1)
  (void)sendAndReadBit_Differential(true);

  // Data bits (LSB first)
  for (int i = 0; i < 8; i++) {
    bool bit = (b >> i) & 1;
    bool rb = sendAndReadBit_Differential(bit);
    if (rb) r |= (1 << i);
  }

  // Stop bit (0)
  (void)sendAndReadBit_Differential(false);

  return r;
}

// Map non-printable ASCII bytes to '?' so Serial Monitor stays clean
char sanitizeChar(uint8_t b) {
  return (b >= 0x20 && b <= 0x7E) ? (char)b : '?';
}

// ----- Serial Input Helper -----
// Reads a line from Serial, trims whitespace, validates 6 hex chars,
// and writes uppercase result into out[CHALLENGE_LEN + 1].
bool readChallenge(char out[CHALLENGE_LEN + 1]) {
  char buf[32];
  size_t len = 0;

  while (true) {
    while (!Serial.available()) {
      // wait for input
    }
    char c = (char)Serial.read();
    if (c == '\r' || c == '\n') {
      if (len == 0) continue; // ignore empty lines / trailing \n after \r
      break;
    }
    if (c == ' ' || c == '\t') continue;
    if (len < sizeof(buf) - 1) {
      buf[len++] = c;
    }
  }
  buf[len] = '\0';

  if (len != CHALLENGE_LEN) {
    return false;
  }

  for (size_t i = 0; i < CHALLENGE_LEN; i++) {
    if (!isxdigit((unsigned char)buf[i])) {
      return false;
    }
    out[i] = (char)toupper((unsigned char)buf[i]);
  }
  out[CHALLENGE_LEN] = '\0';
  return true;
}

void computeUserToken(const char* challengeUpper, char outToken[USER_TOKEN_LEN + 1]) {
  static const char HEX_CHARS[] = "0123456789abcdef";

  char payload[32];
  int len = snprintf(payload, sizeof(payload), "%s:%s", challengeUpper, USER_PIN);

  SHA256 sha256;
  uint8_t digest[32];

  sha256.reset();
  sha256.update(payload, (size_t)len);
  sha256.finalize(digest, sizeof(digest));

  // Convert first 4 bytes (8 lowercase hex chars) to match USER_TOKEN_LEN
  for (uint8_t i = 0; i < USER_TOKEN_LEN / 2; i++) {
    outToken[i * 2]     = HEX_CHARS[(digest[i] >> 4) & 0x0F];
    outToken[i * 2 + 1] = HEX_CHARS[digest[i] & 0x0F];
  }
  outToken[USER_TOKEN_LEN] = '\0';
}

void setup() {
  Serial.begin(9600);
  while (!Serial) {
    ; // wait for USB serial if needed
  }

  timer1_setup();
  data_set_freq(DATA_HZ);
  data_off();

  pinMode(JAM_PIN, OUTPUT);
  tone(JAM_PIN, JAM_HZ);

  Serial.println(F("=== LabServer Token Generator Ready ==="));
}

void loop() {
  char challenge[CHALLENGE_LEN + 1];
  char expectedToken[USER_TOKEN_LEN + 1];
  char recoveredToken[USER_TOKEN_LEN + 1];

  Serial.print(F("\nEnter 6-char challenge: "));
  if (!readChallenge(challenge)) {
    Serial.println(F("Invalid input. Expected 6 hex characters (e.g. 1A2B3C)."));
    return;
  }
  Serial.println(challenge);

  computeUserToken(challenge, expectedToken);

  Serial.print(F("Decoding: "));
  for (size_t i = 0; i < USER_TOKEN_LEN; i++) {
    uint8_t raw = sendAndReadByte((uint8_t)expectedToken[i]);
    char clean = sanitizeChar(raw);
    recoveredToken[i] = clean;
    Serial.print(clean);
  }
  recoveredToken[USER_TOKEN_LEN] = '\0';
  Serial.println();

  Serial.print(F("Recovered token: "));
  Serial.println(recoveredToken);
  Serial.print(F("Command: LOGIN "));
  Serial.println(recoveredToken);
}