#include "transport/conn/cid/spin/spin.h"

int spin_outgoing(int is_server, int peer_spin) {
  /* server reflects the received bit; client sends its inverse */
  return is_server ? (peer_spin & 1) : ((peer_spin & 1) ^ 1);
}

int spin_get(u8 byte0) { return (byte0 & SPIN_BIT) != 0; }

u8 spin_set(u8 byte0, int spin) {
  u8 cleared = byte0 & (u8)~SPIN_BIT;
  return spin ? (cleared | SPIN_BIT) : cleared;
}

int spin_disabled(u8 rand_byte) { return (rand_byte % 8) == 0; }

int spin_random(u8 rand_byte) { return rand_byte >> 7; }

int spin_outgoing_ex(int is_server, int peer_spin, int disabled, int rnd) {
  return disabled ? (rnd & 1) : spin_outgoing(is_server, peer_spin);
}
