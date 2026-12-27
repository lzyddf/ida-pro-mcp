/* The entry's byte address can point into the middle of its own AVR word range. */
volatile unsigned int calibrate = 87;
volatile unsigned int last_reading = 8;

__attribute__((noinline)) unsigned int scale_value(unsigned int x) {
  return (calibrate + x) ^ 0x35u;
}
__attribute__((noinline)) unsigned int integrate(unsigned int a) {
  return scale_value(a) + 11u;
}
__attribute__((noinline)) unsigned int average(unsigned int b) {
  return scale_value(b + 3u) >> 1;
}
__attribute__((noinline)) unsigned int panel_start(void) {
  unsigned int sum = integrate(last_reading) + average(calibrate);
  last_reading = sum;
  return sum;
}
