/* SPDX-License-Identifier: Apache-2.0 */
#include "core/internal.h"

/*
 * No-op Lane B bootstrap used when the build has no strong registration object
 * to pull from the static archive (see CMakeLists.txt). A real Lane B backend
 * defines retk_lane_b_init() in its own translation unit and this file is not
 * compiled.
 */
retk_status_t retk_lane_b_init(void)
{
    return RETK_OK;
}
