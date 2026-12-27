#ifndef CONN_CONNTABLE_IMPL_H
#define CONN_CONNTABLE_IMPL_H

#include "transport/conn/lifecycle/conntable/conntable.h"

/* Internal to conntable (conntable_hash.c): add CID k of slot i to the index,
 * which must not hold it yet. */
void conntable_index_add(conntable* t, usz cap, usz i, int k);

#endif
