/* SPDX-License-Identifier: Apache-2.0 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "core/json_parse.h"
#include "test.h"

static retk_json_value_t *parse_ok(const char *text)
{
    retk_json_value_t *root = NULL;
    retk_status_t status = retk_json_parse(text, strlen(text), &root);

    RETK_CHECK(status == RETK_OK);
    return status == RETK_OK ? root : NULL;
}

static int test_parse_basic(void)
{
    const char *text =
        "{\"name\":\"retk\",\"version\":2,\"ok\":true,"
        "\"list\":[1,2,3],\"nested\":{\"x\":-4.5}}";
    retk_json_value_t *root = parse_ok(text);
    const retk_json_value_t *list;
    const retk_json_value_t *nested;
    int64_t number;
    int flag;

    RETK_REQUIRE(root != NULL);
    RETK_CHECK(retk_json_value_type(root) == RETK_JSON_OBJECT);
    RETK_CHECK(strcmp(retk_json_member_string(root, "name"), "retk") == 0);
    RETK_CHECK(retk_json_member_int(root, "version", &number) == 0 &&
               number == 2);
    RETK_CHECK(retk_json_member_bool(root, "ok", &flag) == 0 && flag == 1);
    RETK_CHECK(retk_json_member_bool(root, "missing", &flag) != 0);

    list = retk_json_get_member(root, "list");
    RETK_CHECK(retk_json_value_count(list) == 3u);
    RETK_CHECK(retk_json_value_int(retk_json_value_at(list, 2), &number) ==
                   0 &&
               number == 3);
    RETK_CHECK(retk_json_value_at(list, 3) == NULL);

    nested = retk_json_get_member(root, "nested");
    RETK_CHECK(retk_json_value_int(retk_json_get_member(nested, "x"),
                                   &number) != 0);
    RETK_CHECK(retk_json_object_count(root) == 5u);
    RETK_CHECK(strcmp(retk_json_object_key_at(root, 0), "name") == 0);
    retk_json_free(root);
    return 0;
}

static int test_escapes(void)
{
    const char *text = "\"caf\\u00e9 \\ud83d\\ude00 \\\"q\\\" \\n\"";
    retk_json_value_t *root = parse_ok(text);
    const char *value;

    RETK_REQUIRE(root != NULL);
    value = retk_json_value_string(root);
    RETK_REQUIRE(value != NULL);
    RETK_CHECK(strcmp(value, "caf\xC3\xA9 \xF0\x9F\x98\x80 \"q\" \n") == 0);
    retk_json_free(root);
    return 0;
}

static int test_rejections(void)
{
    static const char *const bad[] = {
        "{\"a\":1,}",
        "[1,]",
        "{\"a\":1,\"a\":2}",
        "{\"a\" 1}",
        "{\"a\":}",
        "tru",
        "{\"a\":1} extra",
        "[1 2]",
        "\"raw\ncontrol\"",
        "{\"a\":01}",
        "{\"a\":1e}",
        ""
    };
    size_t i;

    for (i = 0u; i < sizeof(bad) / sizeof(bad[0]); ++i) {
        retk_json_value_t *root = NULL;

        RETK_CHECK(retk_json_parse(bad[i], strlen(bad[i]), &root) !=
                   RETK_OK);
        RETK_CHECK(root == NULL);
    }
    {
        char deep[128];
        size_t at = 0u;
        retk_json_value_t *root = NULL;
        int level;

        for (level = 0; level < 40; ++level) {
            deep[at++] = '[';
        }
        for (level = 0; level < 40; ++level) {
            deep[at++] = ']';
        }
        deep[at] = '\0';
        RETK_CHECK(retk_json_parse(deep, at, &root) != RETK_OK);
    }
    return 0;
}

static int test_mutation(void)
{
    retk_json_value_t *root = retk_json_new_object();
    retk_json_value_t *server = retk_json_new_object();
    retk_json_value_t *command = retk_json_new_array();
    char *text = NULL;
    size_t length = 0u;
    static const char *const path[] = { "mcp", "servers", "retk" };

    RETK_REQUIRE(root != NULL && server != NULL && command != NULL);
    RETK_REQUIRE(retk_json_array_push(command,
                                      retk_json_new_string("retk.exe")) ==
                 RETK_OK);
    RETK_REQUIRE(retk_json_array_push(command,
                                      retk_json_new_string("mcp")) ==
                 RETK_OK);
    RETK_REQUIRE(retk_json_array_push(command,
                                      retk_json_new_string("serve")) ==
                 RETK_OK);
    RETK_REQUIRE(retk_json_object_set(server, "command", command) ==
                 RETK_OK);
    RETK_REQUIRE(retk_json_object_set_path(root, path, 3u, server) ==
                 RETK_OK);
    RETK_REQUIRE(retk_json_serialize(root, 2, &text, &length) == RETK_OK);

    {
        retk_json_value_t *reparsed = NULL;

        RETK_REQUIRE(retk_json_parse(text, length, &reparsed) == RETK_OK);
        {
            const retk_json_value_t *mcp =
                retk_json_get_member(reparsed, "mcp");
            const retk_json_value_t *servers =
                retk_json_get_member(mcp, "servers");
            const retk_json_value_t *entry =
                retk_json_get_member(servers, "retk");
            const retk_json_value_t *cmd =
                retk_json_get_member(entry, "command");

            RETK_CHECK(retk_json_value_count(cmd) == 3u);
            RETK_CHECK(strcmp(retk_json_value_string(
                                  retk_json_value_at(cmd, 0)),
                              "retk.exe") == 0);
        }
        retk_json_free(reparsed);
    }
    free(text);
    retk_json_free(root);
    return 0;
}

static int test_replace_and_array_set(void)
{
    retk_json_value_t *root = parse_ok("{\"a\":1,\"b\":2,\"list\":[1,2]}");
    char *text = NULL;
    size_t length = 0u;

    RETK_REQUIRE(root != NULL);
    RETK_REQUIRE(retk_json_object_set(root, "a",
                                      retk_json_new_int(3)) == RETK_OK);
    {
        retk_json_value_t *list =
            retk_json_get_member_mut(root, "list");

        RETK_REQUIRE(list != NULL);
        RETK_REQUIRE(retk_json_array_set(list, 1,
                                         retk_json_new_int(9)) == RETK_OK);
    }
    RETK_REQUIRE(retk_json_serialize(root, -1, &text, &length) == RETK_OK);
    RETK_CHECK(strcmp(text, "{\"a\":3,\"b\":2,\"list\":[1,9]}") == 0);
    free(text);
    retk_json_free(root);
    return 0;
}

static int test_serialize_roundtrip(void)
{
    retk_json_value_t *root = parse_ok(
        "{\"empty\":{},\"none\":[],\"text\":\"a\\\"b\\\\c\\n\","
        "\"big\":9223372036854775807,\"real\":1.5,\"flag\":false}");
    char *text = NULL;
    size_t length = 0u;
    retk_json_value_t *again = NULL;

    RETK_REQUIRE(root != NULL);
    RETK_REQUIRE(retk_json_serialize(root, 2, &text, &length) == RETK_OK);
    RETK_REQUIRE(retk_json_parse(text, length, &again) == RETK_OK);
    RETK_CHECK(retk_json_value_count(retk_json_get_member(again, "empty")) ==
               0u);
    RETK_CHECK(strcmp(retk_json_value_string(
                          retk_json_get_member(again, "text")),
                      "a\"b\\c\n") == 0);
    free(text);
    retk_json_free(root);
    retk_json_free(again);
    return 0;
}

int main(void)
{
    if (test_parse_basic() != 0 || test_escapes() != 0 ||
        test_rejections() != 0 || test_mutation() != 0 ||
        test_replace_and_array_set() != 0 ||
        test_serialize_roundtrip() != 0) {
        return 1;
    }
    RETK_TEST_END();
}
