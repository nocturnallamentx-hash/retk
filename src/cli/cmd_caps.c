/* SPDX-License-Identifier: Apache-2.0 */
#include <stdio.h>

#include "cli/cli.h"
#include "core/capabilities.h"
#include "core/internal.h"

int retk_cmd_caps(retk_cli_t *cli)
{
    char buffer[RETK_CAPABILITIES_MAX];

    (void)cli;
    if (retk_capabilities_json(buffer, sizeof(buffer), NULL) != RETK_OK) {
        return retk_cli_fail("caps");
    }
    (void)printf("%s\n", buffer);
    return RETK_EXIT_OK;
}
