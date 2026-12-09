/* SPDX-License-Identifier: Apache-2.0 */
#ifndef RETK_CAPABILITIES_H
#define RETK_CAPABILITIES_H

#include <stddef.h>

#include "retk/status.h"

/*
 * Single source of truth for the capability document printed by `retk caps`
 * and returned by the MCP `retk_capabilities` tool. Flags reflect what this
 * build can actually execute, never what the source tree wishes it could.
 */
#define RETK_CAPABILITIES_MAX 1024u

retk_status_t retk_capabilities_json(char *buf, size_t cap, size_t *used);

#endif /* RETK_CAPABILITIES_H */
