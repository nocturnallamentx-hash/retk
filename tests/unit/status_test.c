/* SPDX-License-Identifier: Apache-2.0 */
#include <string.h>

#include "core/internal.h"
#include "retk/error.h"
#include "test.h"

int main(void)
{
    int status;

    for (status = (int)RETK_OK; status <= (int)RETK_E_INTERNAL; status++) {
        const char *text = retk_status_string((retk_status_t)status);

        RETK_CHECK(text != NULL);
        RETK_CHECK(text != NULL && text[0] != '\0');
    }

    RETK_CHECK(strcmp(retk_status_string(RETK_OK), "ok") == 0);
    RETK_CHECK(strcmp(retk_status_string(RETK_E_CANCELLED), "cancelled") == 0);
    RETK_CHECK(strcmp(retk_status_string((retk_status_t)999),
                      "unknown status") == 0);

    RETK_CHECK(strcmp(retk_version_string(), RETK_VERSION_STRING) == 0);

    retk_error_clear();
    RETK_CHECK(retk_last_error()->code == RETK_OK);
    RETK_CHECK(retk_last_error()->message[0] == '\0');

    retk_error_set(RETK_E_FORMAT, "bad header %u", 7u);
    RETK_CHECK(retk_last_error()->code == RETK_E_FORMAT);
    RETK_CHECK(strcmp(retk_last_error()->message, "bad header 7") == 0);
    RETK_CHECK(retk_last_error()->has_address == 0);

    retk_error_set_address(RETK_E_ARCH, 0x401000u, "unsupported opcode");
    RETK_CHECK(retk_last_error()->has_address == 1);
    RETK_CHECK(retk_last_error()->address == 0x401000u);
    RETK_CHECK(strcmp(retk_last_error()->message, "unsupported opcode") == 0);

    retk_error_clear();
    RETK_CHECK(retk_last_error()->code == RETK_OK);
    RETK_CHECK(retk_last_error()->address == 0);

    RETK_TEST_END();
}
