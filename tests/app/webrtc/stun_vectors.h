#ifndef TESTS_STUN_VECTORS_H
#define TESTS_STUN_VECTORS_H

#include "common/bytes/span/span.h"
#include "common/bytes/util/bytes.h"

/* STUN messages in hex.
 * STUNV_5769_*: RFC 5769 2.1-2.4.
 * STUNV_CHROME / STUNV_FIREFOX: connectivity checks captured from Chrome 159
 * and Firefox 152 (2027-01-02), password 24 times 'p', our ufrag "uuuu".
 * STUNV_ICE_*: written with Python's hmac, hashlib and zlib. Username
 * "abcdEFGH:Kw3f", password "0123456789abcdefghijklmn", transaction ID
 * a0..ab; REQ carries the attributes Chrome sends plus USE-CANDIDATE;
 * the OK replies map 203.0.113.7:54321 and
 * [2001:db8:1234:5678:11:2233:4455:6677]:32853. */

#define STUNV_5769_REQ                                               \
  "000100582112a442b7e7a701bc34d686fa87dfae802200105354554e20746573" \
  "7420636c69656e74002400046e0001ff80290008932ff9b151263b3600060009" \
  "6576746a3a68367659202020000800149aeaa70cbfd8cb56781ef2b5b2d3f249" \
  "c1b571a280280004e57a3bcf"

#define STUNV_5769_V4                                                \
  "0101003c2112a442b7e7a701bc34d686fa87dfae8022000b7465737420766563" \
  "746f7220002000080001a147e112a643000800142b91f599fd9e90c38c7489f9" \
  "2af9ba53f06be7d780280004c07d4c96"

#define STUNV_5769_V6                                                \
  "010100482112a442b7e7a701bc34d686fa87dfae8022000b7465737420766563" \
  "746f7220002000140002a1470113a9faa5d3f179bc25f4b5bed2b9d900080014" \
  "a382954e4be67bf11784c97c8292c275bfe3ed4180280004c8fb0b4c"

#define STUNV_5769_LT                                                \
  "000100602112a44278ad3433c6ad72c029da412e00060012e3839ee38388e383" \
  "aae38383e382afe382b900000015001c662f2f3439396b39353464364f4c3334" \
  "6f4c394653547679363473410014000b6578616d706c652e6f72670000080014" \
  "f67024656dd64a3e02b8e0712e85c9a28ca89666"

#define STUNV_CHROME                                                 \
  "0001004c2112a4426f304959523534624b73775600060009757575753a6d6477" \
  "33000000c0570004000003e7802a0008bbb396fe69602928002400046e001eff" \
  "00080014625ad8f30e25900d8408e659d3ca864d0832626480280004f3c69f17"

#define STUNV_FIREFOX                                                \
  "0001004c2112a4421c0b732ede4d281139ae652b0006000d757575753a323836" \
  "613331373600000000250000002400046e7f00ff802a0008a9826c4bd315248c" \
  "0008001488296b69d7843ee8a615498455d6fb3c0cf4b65e802800046c4617ef"

#define STUNV_ICE_REQ                                                \
  "000100542112a442a0a1a2a3a4a5a6a7a8a9aaab0006000d6162636445464748" \
  "3a4b773366000000c0570004000003e7802a0008bbb396fe6960292800250000" \
  "002400046e001eff0008001410d6ce9edaac1143e58f787c35d80208ee95c54c" \
  "80280004853d6748"

#define STUNV_ICE_OK4                                                \
  "0101002c2112a442a0a1a2a3a4a5a6a7a8a9aaab002000080001f523ea12d545" \
  "00080014677234663a2a36fc031673e5b2622877d99d5e7b8028000431cb1bdd"

#define STUNV_ICE_OK6                                                \
  "010100382112a442a0a1a2a3a4a5a6a7a8a9aaab002000140002a1470113a9fa" \
  "b295f4dba4b48494ecfcccdc0008001495a0900dec7bbf9f38dc824ba577d71a" \
  "70cd4b1480280004377f5b6d"

#define STUNV_ICE_REQ256                                             \
  "000100602112a442a0a1a2a3a4a5a6a7a8a9aaab0006000d6162636445464748" \
  "3a4b773366000000c0570004000003e7802a0008bbb396fe6960292800250000" \
  "002400046e001eff001c002067fa9ad2d2de9d8bac1ecf72fb102e12680c894c" \
  "ecfdef4e89bb16439a0bdbcf80280004e809fae5"

#define STUNV_ICE_OK256                                              \
  "010100382112a442a0a1a2a3a4a5a6a7a8a9aaab002000080001f523ea12d545" \
  "001c00200bbc7597f9976b7b81f97ae3fdced0cfd3705e95992350dafdd84ea7" \
  "7732ef3e8028000427e42fda"

#define STUNV_ICE_400                                                \
  "0111001c2112a442a0a1a2a3a4a5a6a7a8a9aaab0009000f0000040042616420" \
  "526571756573740080280004cbfd6015"

#define STUNV_ICE_401                                                \
  "011100202112a442a0a1a2a3a4a5a6a7a8a9aaab0009001300000401556e6175" \
  "7468656e74696361746564008028000463c5580c"

#define STUNV_ICE_420                                                \
  "011100482112a442a0a1a2a3a4a5a6a7a8a9aaab0009001500000414556e6b6e" \
  "6f776e20417474726962757465000000000a0006000370010014000000080014" \
  "613e38963df9b429423d8e299d6f26fc96911b538028000438d2663a"

#define STUNV_ICE_487                                                \
  "011100382112a442a0a1a2a3a4a5a6a7a8a9aaab0009001100000457526f6c65" \
  "20436f6e666c6963740000000008001472a899835b83f0ecfd0a3c843389251e" \
  "acd60e5c80280004cbe84b0a"

#define STUNV_MAX 256

/* Decode one of the strings above. */
static inline wired_span stunv_hex(u8 out[STUNV_MAX], const char* h) {
  usz n = wired_cstr_len(h) / 2;
  for (usz i = 0; i < n; i++) {
    out[i] = (u8)(ascii_hex((u8)h[2 * i]) << 4 | ascii_hex((u8)h[2 * i + 1]));
  }
  return wired_span_of(out, n);
}

#endif
