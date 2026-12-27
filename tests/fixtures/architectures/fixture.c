typedef __UINT32_TYPE__ u32;
volatile u32 marker = 0x12345678u;
volatile unsigned char bytes_fixture[] = {0xf7, 0xb2, 0x31, 0xb2, 0x31, 0xb2, 0x5e, 0x18, 0x28, 0x37, 0xa7, 0x54, 0xfe, 0xa4, 0x83, 0x42, 0x56};
volatile unsigned long long wide = 0x1020304050607080ULL;
volatile struct sample { volatile u32 *pointer; u32 value; } record = { &marker, 0x76543210u };
volatile u32 sink;

__attribute__((noinline)) u32 leaf(u32 x) {
  return x + marker;
}
__attribute__((noinline)) u32 middle(u32 x) {
  u32 before = leaf(x + 1);
  if (before & 2) before += leaf(x + 2);
  return before + 7;
}
__attribute__((noinline)) u32 other(u32 n) {
  return leaf(n) ^ 13;
}
void fixture_entry(void) {
  sink = middle(marker) + other(marker) + bytes_fixture[2] + record.value + (u32)wide;
}
