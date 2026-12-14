#ifndef PQC_PEER_H
#define PQC_PEER_H
#include <time.h>
#include "pqc/identity.h"

/* now is an additional validity check. The TLS library also checks real time.
 * expected is mandatory for local identity installation, NULL for a peer. */
int pqc_verify_peer(const byte *anchor, int anchor_len, const byte *leaf, int leaf_len,
    const char *name, const WOLFTPM2_KEY *expected, time_t now);
#endif
